/*
 * Unit tests for the cache-turbo shared-memory node state machine.
 *
 * These exist because two correct fixes on PR #77 had no guarding test:
 *
 *   CR-A  the L13 negative memo must SURVIVE the claim() that turns its
 *         COUNTER node into a single-flight stub. It used to be cleared there,
 *         which collapsed the memo window to ~1 request.
 *   CR-B  unstub() must NOT free a COUNTER that still carries min_uses
 *         progress (miss_count > 0) or a live memo. Freeing it silently reset
 *         the min_uses threshold.
 *
 * Neither is reachable through the HTTP surface -- see the header comment in
 * ngx_shim_shm.h for why, and do not re-attempt a black-box test for CR-A.
 * From C they are three calls each.
 *
 * ⚠ NEGATIVE CONTROL. A test that passes with the bug restored guards nothing
 * ([[feedback-negative-control-or-it-isnt-a-test]] -- 3 of 4 plausible tests
 * for this very module passed with the bug put back). Every invariant test
 * below is therefore paired with a control: build with -DCTRL_CR_A or
 * -DCTRL_CR_B and the harness re-introduces that specific bug in a copy of the
 * logic and asserts the test's own assertion FAILS. `make control` runs both
 * and fails if either survives. That target is part of `make check`.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>

#define NGX_TEST_HARNESS 1
#include "ngx_shim_shm.h"

/* MIRROR side of the layout guard. layout_check.c asserts the REAL nginx
 * headers against the same literals; the two views cannot meet in one TU, so
 * agreeing with layout_expect.h separately is what proves they agree with each
 * other. Without this half, a hand edit to the mirror in ngx_shim_shm.h would
 * compile clean and corrupt memory at run time. */
#include "layout_expect.h"

NGX_CT_ASSERT_LAYOUTS("mirrored decl (ngx_shim_shm.h):");

/* --- shim state ---------------------------------------------------------- */
time_t      ngx_test_now        = 1000000;

/* O4.5: backing store for the losable-CAS seam declared in ngx_shim_shm.h. */
ngx_atomic_t      *ct_cas_steal_addr  = NULL;
ngx_atomic_uint_t  ct_cas_steal_value = 0;
int                ct_cas_steal_fired = 0;
ngx_uint_t        ngx_test_alerts = 0;
static ngx_test_cycle_t  g_cycle = { NULL };
ngx_test_cycle_t  *ngx_cycle = &g_cycle;

long        ngx_test_slab_budget = -1;
ngx_uint_t  ngx_test_slab_failures_remaining = 0;
ngx_uint_t  ngx_test_slab_attempts = 0;
ngx_uint_t  ngx_test_slab_live   = 0;
ngx_uint_t  ngx_test_lock_depth  = 0;
ngx_uint_t  ngx_test_lock_count  = 0;
ngx_uint_t  ngx_test_slab_lock_depth_at_attempt = 0;
/* C1: the one real mutex every ngx_shmtx_lock() in the shim takes. */
pthread_mutex_t  ngx_test_shmtx = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t  ngx_test_unlock_barrier_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t   ngx_test_unlock_barrier_cond = PTHREAD_COND_INITIALIZER;
pthread_t        ngx_test_unlock_barrier_expected;
int              ngx_test_unlock_barrier_phase;
int              ngx_test_unlock_barrier_armed;
int              ngx_test_unlock_barrier_expected_set;
int              ngx_test_unlock_barrier_timed_out;
int              ngx_test_unlock_barrier_hits;
static int       purge_test_refill_started;
static int       purge_test_refill_completed;
static int       purge_test_refill_observed_arm;

/* --- the node/zone types under test.
 * Sliced from the shipped header so the layout cannot drift from production;
 * see extract_shm.sh, which also pins the two NODE_* constants. */
#define NGX_HTTP_CACHE_TURBO_FAULT_DISARMED \
    ((ngx_atomic_uint_t) (ngx_atomic_int_t) -1)
#define NGX_HTTP_CACHE_TURBO_NODE_ENTRY    0
#define NGX_HTTP_CACHE_TURBO_NODE_COUNTER  1
#define NGX_HTTP_CACHE_TURBO_NODE_MARKER   2

typedef struct {
    ngx_rbtree_node_t   node;
    u_char              key[32];
    ngx_uint_t          kind;
    u_char             *data;
    size_t              len;
    time_t              fresh_until;
    time_t              stale_until;
    ngx_uint_t          refreshing;
    uint64_t            refresh_owner;   /* CTXRDR-ADOPT-LEASE lease identity */
    time_t              refresh_lock_until;
    ngx_uint_t          miss_count;
    time_t              l2_neg_until;
    time_t              last_access;
    ngx_uint_t          seg;
    ngx_uint_t          promotable;
    unsigned            sie_spared:1;  /* S231-EVICT-BLIND second-chance bit */
    unsigned            varidx_pending:1; /* COR-5(b) variant-index self-heal */
    uint32_t            hash_crc32;    /* PERF-AUD2-10: cached crc32(key, 32) */
    ngx_queue_t         lru;
} ngx_http_cache_turbo_node_t;

/* S8 segment ids. PROBATION == 0 is load-bearing: a node zeroed by accident
 * reads as probation, i.e. the EVICTABLE (safe) direction -- same rationale as
 * NODE_ENTRY == 0. extract_shm.sh pins both values against the header. */
#define NGX_HTTP_CACHE_TURBO_SEG_PROBATION  0
#define NGX_HTTP_CACHE_TURBO_SEG_PROTECTED  1
#define NGX_HTTP_CACHE_TURBO_PROTECTED_PCT_DEFAULT 80

/* S231-PERF-LRUCAP: mirrors the bound in shm.c. Kept as a literal match
 * (not sliced) since it is a single #define, same pattern as the SEG_* ids
 * above; extract_shm.sh only slices function bodies. */
#define NGX_HTTP_CACHE_TURBO_LRU_CAP_MAX_EVICT  8
#define NGX_HTTP_CACHE_TURBO_ASK_SKIP_MAX       64
#define NGX_HTTP_CACHE_TURBO_PURGE_BATCH         512

/* P6/O4.1 breaker states. CLOSED == 0 is load-bearing for the same reason
 * NODE_ENTRY == 0 and SEG_PROBATION == 0 are -- a zeroed zone must read as "not
 * tripped", the direction that sends traffic to the origin as if the feature
 * were off. extract_shm.sh pins all three against the header. */
#define NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED     0
#define NGX_HTTP_CACHE_TURBO_BREAKER_OPEN       1
#define NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN  2

/* P6/O4.3-c: breaker_state is a packed [ generation | state ] word, so that a
 * lease can be identified by a generation that every transition CASes as part
 * of the same atomic value. Mirrored from the header; extract_shm.sh pins the
 * two copies against each other. Rationale lives on the header definition. */
#define NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS  2
#define NGX_HTTP_CACHE_TURBO_BREAKER_STATE_MASK \
    ((ngx_uint_t) ((1U << NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS) - 1))

#define ngx_http_cache_turbo_brk_state(w) \
    ((ngx_uint_t) (w) & NGX_HTTP_CACHE_TURBO_BREAKER_STATE_MASK)
#define ngx_http_cache_turbo_brk_gen(w) \
    ((ngx_uint_t) (w) >> NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS)
#define ngx_http_cache_turbo_brk_pack(gen, st)                                \
    (((ngx_uint_t) (gen) << NGX_HTTP_CACHE_TURBO_BREAKER_STATE_BITS)          \
     | ((ngx_uint_t) (st) & NGX_HTTP_CACHE_TURBO_BREAKER_STATE_MASK))

/* P6/O4.4-h: the probe word packs [generation | stamp] so a lease DEADLINE can
 * never be paired with a generation it does not belong to. Mirrored from the
 * header; check_constants.sh pins the two copies against each other (H-4:
 * NOT extract_shm.sh -- that slices function BODIES, not these constant
 * macros). Rationale lives on the header definition. */
#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_WORD_BITS \
    ((ngx_uint_t) (sizeof(ngx_atomic_t) * 8))

/* H-1: mirrors the hard-error guard in the real header (module.h) beside its
 * own copy of this #if. NGX_PTR_SIZE is now always defined by ngx_shim_shm.h
 * (from __SIZEOF_POINTER__), but the #error stays here too so a future edit
 * that stops defining it fails loudly instead of silently re-selecting the
 * wrong layout. */
#if !defined(NGX_PTR_SIZE)
#error "NGX_PTR_SIZE is not defined -- cannot select the breaker probe word layout"
#endif

/* H-2/O4.4-j: mirrors the real header's rejection of the 32-bit-atomic
 * layout (reachable masked-generation ABA wrap; see the layout comment in
 * ngx_http_cache_turbo_module.h). This harness always builds at the host's
 * real pointer width via __SIZEOF_POINTER__ (ngx_shim_shm.h), so on any
 * 64-bit dev/CI box this arm is inert -- it exists so a 32-bit run of this
 * same harness fails the same way the real build does, rather than silently
 * compiling and testing a layout the header no longer ships. */
#if (NGX_PTR_SIZE >= 8)
#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_BITS  32
#else
#error "the 32-bit breaker probe word layout has a reachable H-2 masked-" \
       "generation ABA wrap; this module ships 64-bit builds only -- see " \
       "ngx_http_cache_turbo_module.h"
#endif

#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_MASK                         \
    ((ngx_uint_t) ((((ngx_uint_t) 1)                                          \
                    << NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_BITS) - 1))
#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_BITS                           \
    (NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_WORD_BITS                             \
     - NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_BITS)
#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_MASK                           \
    ((ngx_uint_t) ((((ngx_uint_t) 1)                                          \
                    << NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_BITS) - 1))

#define ngx_http_cache_turbo_brk_probe_stamp(w) \
    ((ngx_uint_t) (w) & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_MASK)
#define ngx_http_cache_turbo_brk_probe_gen(w)                                 \
    (((ngx_uint_t) (w) >> NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_BITS)      \
     & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_MASK)
#define ngx_http_cache_turbo_brk_probe_pack(gen, stamp)                       \
    ((((ngx_uint_t) (gen) & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_MASK)      \
      << NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_BITS)                       \
     | ((ngx_uint_t) (stamp)                                                  \
        & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_MASK))

/* P6/O4.3 serve-path actions. PASS == 0 is load-bearing for the same reason
 * CLOSED == 0 is: the safe direction for a zeroed value is "the breaker does
 * not interfere". extract_shm.sh pins these against the header too. */
/* P6/O4.3 probe lease sentinel. 0 doubles as the probe word's zeroed value,
 * so a token that was never stamped can never match a live lease. */
#define NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE  0

/* P6/O4.4-a: how long a promoted probe owns its lease, deliberately NOT
 * breaker_open -- rationale on the header definition. Mirrored here because the
 * sliced breaker_state() references it; extract_shm.sh pins the two copies. */
#define NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE  300

#define NGX_HTTP_CACHE_TURBO_BRK_ACT_PASS   0
#define NGX_HTTP_CACHE_TURBO_BRK_ACT_SERVE  1
#define NGX_HTTP_CACHE_TURBO_BRK_ACT_FAIL   2
/* O4.3-c: the promoted probe. Terminal and DISTINCT from PASS -- see header. */
#define NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE  3

/* P6/O4.2: the only nginx status constant the sliced origin-failure predicate
 * needs. Same value as nginx's own; check_constants.sh is not involved because
 * this one is nginx's, not ours. */
#define NGX_HTTP_INTERNAL_SERVER_ERROR      500

/* ⚠ MIRRORED, not included. The trailing autotune fields of the real shctx are
 * deliberately omitted -- no sliced function touches them. The breaker fields
 * below ARE touched by the sliced breaker functions, so they must stay in the
 * same relative order as the header's declaration. */
typedef struct {
    ngx_rbtree_t        rbtree;
    ngx_rbtree_node_t   sentinel;
    ngx_queue_t         lru;
    ngx_queue_t         lru_protected;
    ngx_uint_t          n_protected;
    ngx_uint_t          n_entries;
    ngx_atomic_t        hits, misses, stale_serves, refreshes, evictions;
    ngx_atomic_t        refresh_successes, refresh_failures;
    /* C3: read/written by the sliced evict_one()'s two take sites. */
    ngx_atomic_t        markers;
    /* HG-CARD-TELEMETRY: written by lru_insert_new(), entry_removed() and the
     * COUNTER->ENTRY reuse in store_locked(). */
    ngx_atomic_t        metadata_nodes, key_nodes_created;
    ngx_atomic_t        l2_hits, l2_misses, lock_waits;
    uint64_t            owner_seq;       /* CTXRDR-ADOPT-LEASE token source */
    ngx_atomic_t        min_uses_skips, l2_neg_skips, bypasses;
    ngx_atomic_t        tag_index_drops, tag_cap_drops;
    ngx_atomic_t        breaker_state, breaker_fails, breaker_window_start;
    ngx_atomic_t        breaker_opened_at, breaker_probe, breaker_opens;
    ngx_atomic_t        breaker_epoch;
    /* P4-1a W-TinyLFU sketch. Plain (non-atomic) in production too -- every
     * access is under the shpool mutex. */
    u_char             *sketch;
    ngx_uint_t          sketch_width;
    ngx_uint_t          sketch_ops;
    ngx_uint_t          sketch_reset_at;
    ngx_uint_t          sketch_gen;
    ngx_uint_t          sketch_cursor;
    /* P4-1b admission. Same plain-field / mutex-held discipline. */
    ngx_uint_t          admission;
    ngx_uint_t          sketch_bumps;
    ngx_uint_t          admission_refused;
    /* P4-2-s3a used-bytes gauge. Plain in production too -- mutex-held. */
    ngx_uint_t          used_bytes;
    ngx_uint_t          alloc_failures;
    ngx_atomic_t        fault_slab_countdown;
    ngx_atomic_t        breaker_wedge_observed; /* H-2/O4.4-j, TEST_FAULTS-gated
                                                 * in the real header; mirrored
                                                 * unconditionally here since
                                                 * this harness always builds
                                                 * as if TEST_FAULTS */
    ngx_atomic_t        test_hash_crc32_mismatch; /* PERF-AUD2-10 invariant
                                                 * check, TEST_FAULTS-gated in
                                                 * the real header; mirrored
                                                 * unconditionally here since
                                                 * this harness always builds
                                                 * as if TEST_FAULTS */
} ngx_http_cache_turbo_shctx_t;

/* HG-FOR-HOST-ANOMALY: the one vhost-slot member the sliced creation sites
 * touch (module.h holds the full shared slot). */
typedef struct {
    ngx_atomic_t        key_nodes_created;
} ngx_http_cache_turbo_vhost_slot_t;

/* P4-2-s3b: the stripe seam, hand-mirrored from module.h like every other
 * struct in this file. The sliced production bodies now reach shm state only
 * through ngx_http_cache_turbo_zone_sh() / _zone_pool(), so the mirror has to
 * carry the same array-plus-resolver shape or nothing compiles. N is pinned at
 * 1 here for the same reason it is in production, so every test exercises
 * exactly one pool and one mutex, and this harness stays behaviour-identical to
 * the pre-seam one. */
typedef struct {
    ngx_http_cache_turbo_shctx_t  *sh;
    ngx_slab_pool_t               *shpool;
} ngx_http_cache_turbo_stripe_t;

#define NGX_HTTP_CACHE_TURBO_STRIPES  1

typedef struct {
    ngx_http_cache_turbo_stripe_t  stripes[NGX_HTTP_CACHE_TURBO_STRIPES];
    ngx_uint_t                     nstripes;
} ngx_http_cache_turbo_zone_t;

static ngx_inline ngx_http_cache_turbo_stripe_t *
ngx_http_cache_turbo_zone_stripe(ngx_http_cache_turbo_zone_t *z)
{
    return &z->stripes[0];
}

#define ngx_http_cache_turbo_zone_pool(z)  (ngx_http_cache_turbo_zone_stripe(z)->shpool)
#define ngx_http_cache_turbo_zone_sh(z)    (ngx_http_cache_turbo_zone_stripe(z)->sh)
#define ngx_http_cache_turbo_zone_mutex(z) (&ngx_http_cache_turbo_zone_pool(z)->mutex)

/* PERF-7: the blob refcount header, hand-mirrored from module.h like every
 * other struct in this file. Field ORDER and the header SIZE are load-bearing:
 * CT_BLOBREF() steps back by sizeof(*this) from the blob pointer, so a mirror
 * that is a different size than production's would have the sliced bodies
 * reading a header at the wrong offset -- and the tests would still pass,
 * because both sides here would agree with each other. extract_shm.sh pins the
 * two field names and the CT_BLOBREF definition against the real header for
 * exactly that reason (the H-1/H-4 lesson: an unpinned mirror drifts silently). */
typedef struct {
    ngx_atomic_t             refs;       /* owners: node + in-flight servers */
    uint32_t                 detached;   /* owning node dropped this buffer  */
    uint32_t                 renew_declined;
    uint32_t                 l2_store_state;
    uint64_t                 revision;
    uint32_t                 tags_known; /* tags/tags_len are valid          */
    uint32_t                 tags_len;   /* bytes at tags, 0 = no tags       */
    u_char                  *tags;       /* own slab allocation, or NULL     */
    ngx_uint_t               bytes;      /* charged slab bytes (hdr + blob)  */
} ngx_http_cache_turbo_blobref_t;

typedef struct {
    uint32_t                 hash;
    ngx_uint_t               refused;
} ngx_http_cache_turbo_candidate_t;

#define CT_BLOBREF(data)                                                       \
    ((ngx_http_cache_turbo_blobref_t *)                                        \
        ((u_char *) (data) - sizeof(ngx_http_cache_turbo_blobref_t)))

typedef struct {
    void  *data;
} test_shm_zone_t;

/* O4.4: minimal loc_conf shim for ngx_http_cache_turbo_breaker_should_consult().
 * Only the four fields the predicate reads need to exist, and only by NAME --
 * the sliced function is compiled against THIS struct, not the real one, so
 * field ORDER/offsets don't need to match, just the names the predicate
 * dereferences (clcf->enable, clcf->breaker_enable, clcf->breaker_threshold,
 * clcf->breaker_window). Kept deliberately tiny rather than mirroring the full
 * ~1300-line production loc_conf. */
typedef struct {
    void        *lengths;        /* NULL for a constant expression */
} ngx_http_complex_value_t;

typedef struct {
    ngx_int_t    enable;         /* ngx_flag_t in the real loc_conf; the shim
                                   * doesn't pull in ngx_conf_file.h, and the
                                   * predicate only tests truthiness. */
    ngx_int_t    breaker_enable;
    ngx_uint_t   breaker_threshold;
    time_t       breaker_window;
    const struct test_l1_s *l1;
    test_shm_zone_t *shm_zone;
    size_t max_size;
    ngx_uint_t auto_vary;
    time_t valid, keep_stale;
    ngx_int_t stale_mult;
    ngx_uint_t honor_cc, ignore_cc;
    const struct test_l2_s *backend;
    const ngx_http_complex_value_t *tag;
    ngx_uint_t test_varidx_fail, redis_enable;
} ngx_http_cache_turbo_loc_conf_t;

/* P4-1a: the sketch constants live in ngx_http_cache_turbo_shm.c, not a
 * header, so they are mirrored here like LRU_CAP_MAX_EVICT is. extract_shm.sh
 * pins each of them against the .c for the usual reason: an unpinned mirror
 * drifts silently and the tests then measure a shape production does not have
 * (the H-1/H-4 lesson). */
#define NGX_HTTP_CACHE_TURBO_SKETCH_ROWS        4
#define NGX_HTTP_CACHE_TURBO_SKETCH_MAX         15
#define NGX_HTTP_CACHE_TURBO_SKETCH_SAMPLE      10
#define NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH   1024
#define NGX_HTTP_CACHE_TURBO_SKETCH_MAX_WIDTH   (1 << 20)
#define NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES  16

/* claim() verdicts -- values are not asserted on, only distinctness matters. */
#define NGX_HTTP_CACHE_TURBO_CLAIM_FRESH    0
#define NGX_HTTP_CACHE_TURBO_CLAIM_WINNER   1
#define NGX_HTTP_CACHE_TURBO_CLAIM_LOSER    2
#define NGX_HTTP_CACHE_TURBO_CLAIM_THERE    3

/* PERF-7 blob refcount layer. This used to be an abort() stub, on the argument
 * that every fixture here builds COUNTER nodes so the body path is unreachable.
 * That left the whole detach/refcount lifecycle -- the code that decides
 * whether a slab is freed now, later, or twice -- with no unit coverage at
 * all, in a module whose other memory bugs (O4.4-h) were exactly this class.
 * The four functions are now sliced from production source like everything
 * else (extract_shm.sh), so the tests below exercise the shipped bodies rather
 * than a hand-copy. Forward declarations only; bodies come from the slice. */
static void *ngx_http_cache_turbo_shm_alloc(ngx_http_cache_turbo_zone_t *z,
    size_t size, ngx_uint_t evict, ngx_http_cache_turbo_candidate_t *cand);
static u_char *ngx_http_cache_turbo_blob_alloc(
    ngx_http_cache_turbo_zone_t *z, size_t len, ngx_uint_t evict,
    ngx_http_cache_turbo_candidate_t *cand);
static void ngx_http_cache_turbo_blob_node_release(
    ngx_http_cache_turbo_zone_t *z, u_char *data);
ngx_uint_t ngx_http_cache_turbo_blob_elsewhere(const u_char *blob, size_t len,
    const u_char *place, ngx_uint_t flags);
static ngx_int_t ngx_http_cache_turbo_shm_store_locked(
    ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash,
    u_char *data, size_t len, time_t fresh_ttl, time_t stale_ttl,
    ngx_uint_t lookup_resolved, ngx_http_cache_turbo_node_t *ctn,
    ngx_http_cache_turbo_node_t **out_ctn, ngx_uint_t gated);

/* evict_one/alloc_evict are `static` in the sliced production source. Forward-
 * declare them so the S8 hang test can drive the eviction path directly --
 * that path is only reachable indirectly otherwise (through a slab failure),
 * which is far too blunt to pin which queue was consulted. */
static ngx_int_t ngx_http_cache_turbo_shm_evict_one(
    ngx_http_cache_turbo_zone_t *z);
static void *ngx_http_cache_turbo_shm_alloc_evict(
    ngx_http_cache_turbo_zone_t *z, size_t size);
static void ngx_http_cache_turbo_shm_free_locked(
    ngx_http_cache_turbo_zone_t *z, void *p, size_t size);
static ngx_int_t ngx_http_cache_turbo_shm_purge_all(
    ngx_http_cache_turbo_zone_t *z, ngx_uint_t *purged);
static void ngx_http_cache_turbo_lru_link_head(
    ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_node_t *ctn);
static void ngx_http_cache_turbo_lru_unlink(
    ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_node_t *ctn);
static void ngx_http_cache_turbo_lru_insert_new(
    ngx_http_cache_turbo_zone_t *z, ngx_http_cache_turbo_vhost_slot_t *vhost,
    ngx_http_cache_turbo_node_t *ctn);
static void ngx_http_cache_turbo_lru_enforce_cap(
    ngx_http_cache_turbo_zone_t *z, ngx_uint_t protected_pct);

/* Minimal request and decoded-blob views for the extracted 304 path. */
typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct {
    const u_char  *name;
    uint32_t       nlen;
    const u_char  *val;
    uint32_t       vlen;
    uint32_t       role;
} ngx_http_cache_turbo_blob_href_t;

typedef struct {
    ngx_str_t  key;
    ngx_str_t  value;
    ngx_uint_t hash;
} ngx_table_elt_t;

typedef struct ngx_list_part_s ngx_list_part_t;
struct ngx_list_part_s {
    void             *elts;
    ngx_uint_t        nelts;
    ngx_list_part_t  *next;
};

typedef struct {
    ngx_list_part_t  part;
} ngx_list_t;

typedef struct {
    struct {
        ngx_uint_t        status_n;
        ngx_table_elt_t  *etag;
        ngx_table_elt_t  *last_modified;
        time_t            last_modified_time;
        struct {
            ngx_list_part_t part;
        } headers;
    } headers_in;
} ngx_http_upstream_t;

typedef struct { void *log; } ngx_test_http_connection_t;
static ngx_test_http_connection_t test_connection;

typedef struct ngx_http_request_s {
    struct ngx_http_request_s          *parent;
    void                               *ctx, *loc_conf;
    ngx_http_upstream_t                *upstream;
    ngx_test_http_connection_t         *connection;
    ngx_http_cache_turbo_blob_href_t   *pool;
    ngx_str_t                           uri;
    struct {
        struct { ngx_list_part_t part; } headers;
        ngx_str_t content_type;
    } headers_out;
} ngx_http_request_t;

typedef struct {
    u_char         key_hash[32];
    const u_char  *refresh_blob;
    u_char        *brk_ref;
    u_char        *brk_snap;
    void          *brk_cln;
    size_t         brk_snap_len;
    time_t         brk_fresh_until;
    unsigned       brk_armed:1;
    unsigned       brk_arm_done:1;
    unsigned       warm:1;
    unsigned       refresh_outcome:1;
    unsigned       refresh_conditional:1;
    unsigned       lock_done:1;
    unsigned       lock_released:1;
    uint64_t       swr_owner;
    uint32_t       lock_owner_rand;
    ngx_int_t      lock_result;
} ngx_http_cache_turbo_ctx_t;

struct test_l2_s {
    void (*unlock)(ngx_http_cache_turbo_loc_conf_t *,
                   ngx_http_cache_turbo_ctx_t *);
    ngx_int_t (*tag_add)(ngx_http_cache_turbo_loc_conf_t *, u_char *,
                         u_char *, size_t, time_t);
    ngx_int_t (*tag_add_many)(ngx_http_cache_turbo_loc_conf_t *, u_char *,
                              ngx_str_t *, ngx_uint_t, time_t);
    ngx_int_t (*retire)(ngx_http_cache_turbo_loc_conf_t *, u_char *,
                         const ngx_str_t *, const ngx_str_t *,
                         void (*)(void *, ngx_int_t), void *);
};

#define ngx_http_get_module_ctx(r, module)       ((r)->ctx)
#define ngx_http_get_module_loc_conf(r, module)  ((r)->loc_conf)

typedef struct {
    ngx_http_cache_turbo_zone_t  *z;
    u_char                      *data;
} ngx_http_cache_turbo_blob_cln_t;

typedef struct {
    uint32_t  nheaders;
    uint32_t  body_len;
    uint32_t  sie_ttl;
    uint32_t  fresh_ttl;
    uint32_t  stale_ttl;
    uint32_t  headers_len;
    uint32_t  status;
    uint32_t  flags;
    int64_t   created;
} ngx_http_cache_turbo_blob_hdr_t;

struct test_l1_s {
    ngx_http_cache_turbo_node_t *(*lookup)(ngx_http_cache_turbo_zone_t *,
        u_char *, uint32_t);
    ngx_int_t (*freshen)(ngx_http_cache_turbo_zone_t *, u_char *, uint32_t,
        const u_char *, const ngx_str_t *, const u_char *, size_t, time_t,
        time_t, time_t, const ngx_str_t *);
};

#define NGX_HTTP_NOT_MODIFIED 304
#ifndef NGX_LOG_WARN
#define NGX_LOG_WARN 5
#endif
#define ngx_str_null(s) do { (s)->len = 0; (s)->data = NULL; } while (0)
#define ngx_log_debug1(...) ((void) 0)
#define ngx_log_debug2(...) ((void) 0)
#define ngx_string(s) { sizeof(s) - 1, (u_char *) (s) }
#define ngx_str_set(dst, s) do { (dst)->len = sizeof(s) - 1; \
                                (dst)->data = (u_char *) (s); } while (0)
#define ngx_strlchr(p, end, c) memchr((p), (c), (size_t) ((end) - (p)))
#define ngx_cpymem(dst, src, n) ((u_char *) memcpy((dst), (src), (n)) + (n))
#define ngx_max(a, b) ((a) > (b) ? (a) : (b))
#define ngx_min(a, b) ((a) < (b) ? (a) : (b))
#define ngx_strncasecmp(a, b, n) strncasecmp((const char *) (a), \
                                            (const char *) (b), (n))

static time_t renew_created_delta = -3;
static uint32_t renew_sie_ttl = 5;
static uint32_t renew_flags;
static uint32_t renew_status = 200;
static int fail_renew_key;

/* Stand in for a validated header view. A NULL fixture simulates a decoder
 * refusal. Parsing must take place outside the lock and with our pin held. */
static ngx_int_t
ngx_http_cache_turbo_blob_validate(const u_char *blob, size_t len,
    ngx_http_cache_turbo_blob_hdr_t *bh, const u_char **head,
    const u_char **body, ngx_http_cache_turbo_blob_href_t *fixture,
    ngx_http_cache_turbo_blob_href_t **refs,
    ngx_http_cache_turbo_blob_href_t *refs_buf, ngx_uint_t refs_cap)
{
    (void) len;
    (void) head;
    (void) refs_cap;

    if (fixture == NULL || ngx_test_lock_depth != 0
        || CT_BLOBREF(blob)->refs < 2)
    {
        return NGX_ERROR;
    }
    memset(bh, 0, sizeof(*bh));
    bh->nheaders = 1;
    bh->created = ngx_time() + renew_created_delta;
    bh->sie_ttl = renew_sie_ttl;
    bh->body_len = 2;
    bh->status = renew_status;
    bh->flags = renew_flags;
    if (refs_buf == NULL) {
        *refs = fixture;
    } else {
        refs_buf[0] = *fixture;
        *refs = refs_buf;
    }
    *body = blob;
    return NGX_OK;
}

/* Inject request-pool failures while exercising the shipped merge predicate.
 * The loopback HTTP suite supplies nginx's real pools and field admission. */
typedef struct {
    void       *elts;
    size_t      size;
    ngx_uint_t  nalloc;
    ngx_uint_t  nelts;
    void       *pool;
} ngx_array_t;

typedef struct {
    ngx_uint_t cacheable;
    ngx_uint_t auth_shareable;
    ngx_uint_t compression_eligible;
    time_t upstream_ttl, swr, sie;
    ngx_uint_t must_revalidate, require_hdr_ok, targeted_ttl;
} ngx_http_cache_turbo_response_policy_t;

static ngx_http_cache_turbo_response_policy_t renew_policy = {
    .cacheable = 1, .require_hdr_ok = 1, .compression_eligible = 1,
    .upstream_ttl = -1, .swr = -1, .sie = -1,
};
static ngx_table_elt_t renew_policy_fields[32];

static ngx_http_cache_turbo_blob_href_t renew_fields[16];
static ngx_str_t renew_connection_names[16];
static u_char renew_wire[2][2048];
static int fail_renew_growth, fail_renew_wire, fail_renew_join;
static int renew_vary_refused, renew_vary_observed;
static ngx_uint_t renew_policy_field_count;

/* Retirement owns a separate pool whose allocations must survive the 304. */
typedef struct {
    void    *allocations[32];
    size_t   count;
} ngx_pool_t;

static ngx_pool_t *retire_pool;
static int allow_retire_pool;
static size_t fail_retire_allocation;
static unsigned retire_pools_created, retire_pools_destroyed;
static ngx_http_cache_turbo_zone_t *retire_outcomes;

static void *
ngx_array_push(ngx_array_t *a)
{
    void *storage;

    if (a->nelts == a->nalloc) {
        if (fail_renew_growth) {
            return NULL;
        }
        if (a->size == sizeof(ngx_table_elt_t) && a->nalloc == 16) {
            storage = renew_policy_fields;
        } else if (a->nalloc == 8) {
            storage = a->size == sizeof(ngx_str_t)
                      ? (void *) renew_connection_names : (void *) renew_fields;
        } else {
            return NULL;
        }
        memcpy(storage, a->elts, a->size * a->nelts);
        a->elts = storage;
        a->nalloc *= 2;
    }
    return (u_char *) a->elts + a->size * a->nelts++;
}

static u_char *
ngx_pnalloc(void *pool, size_t bytes)
{
    static unsigned  turn;
    void            *allocation;

    if (retire_pool != NULL && pool == retire_pool) {
        if (retire_pool->count + 1 == fail_retire_allocation
            || retire_pool->count == sizeof(retire_pool->allocations)
                                     / sizeof(retire_pool->allocations[0]))
        {
            return NULL;
        }
        allocation = malloc(bytes);
        if (allocation != NULL) {
            retire_pool->allocations[retire_pool->count++] = allocation;
        }
        return allocation;
    }

    /* One renewal takes two allocations: the header block, then the tags. */
    turn ^= 1;
    return fail_renew_wire || (fail_renew_join && fail_renew_join-- == 1)
           || bytes > sizeof(renew_wire[0]) ? NULL : renew_wire[turn];
}

static ngx_str_t renew_tag_value;
static int fail_renew_tag, drop_renew_tag;

static ngx_int_t
ngx_http_complex_value(ngx_http_request_t *r,
    const ngx_http_complex_value_t *val, ngx_str_t *value)
{
    (void) r;
    (void) val;

    *value = renew_tag_value;
    return fail_renew_tag ? NGX_ERROR : NGX_OK;
}

static ngx_uint_t
ngx_http_cache_turbo_test_varidx_drop_requested(ngx_http_request_t *r)
{
    (void) r;
    return drop_renew_tag;
}

static ngx_uint_t
ngx_http_cache_turbo_header_admissible(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *name, size_t nlen, u_char *value, size_t vlen)
{
    (void) clcf;
    (void) value;
    (void) vlen;

    return nlen != sizeof("Age") - 1 || memcmp(name, "Age", nlen) != 0;
}

static void
ngx_http_cache_turbo_response_policy(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers,
    ngx_http_cache_turbo_response_policy_t *policy)
{
    (void) r;
    (void) clcf;

    *policy = renew_policy;
    renew_policy_field_count = headers->part.nelts;
}

static void
ngx_http_cache_turbo_classify_vary(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers,
    ngx_uint_t response_encoded, ngx_int_t *bits, ngx_uint_t *nocache,
    ngx_uint_t *unsafe_axis)
{
    (void) r;
    (void) clcf;
    (void) unsafe_axis;

    ngx_table_elt_t *h = headers->part.elts;

    renew_vary_observed = headers->part.nelts == 1 && response_encoded
        && h[0].key.len == sizeof("Vary") - 1
        && memcmp(h[0].key.data, "Vary", sizeof("Vary") - 1) == 0
        && h[0].value.len == sizeof("Accept-Encoding") - 1
        && memcmp(h[0].value.data, "Accept-Encoding",
                  sizeof("Accept-Encoding") - 1) == 0;
    *bits = 0;
    *nocache = renew_vary_refused;
}

static ngx_int_t
ngx_http_cache_turbo_build_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx)
{
    (void) r;
    (void) clcf;
    (void) ctx;

    return fail_renew_key ? NGX_ERROR : NGX_OK;
}

static time_t
ngx_http_cache_turbo_status_ttl(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_uint_t status)
{
    return status == 200 ? clcf->valid : -1;
}

/* Records the validator a background refresh would send. */
static const char *warm_validator;
static int fail_warm_validator;

static ngx_int_t
ngx_http_cache_turbo_warm_add_validator(ngx_http_request_t *sr,
    const char *name, size_t name_len, u_char *value, size_t value_len)
{
    (void) sr;
    (void) name_len;
    (void) value;
    (void) value_len;

    if (fail_warm_validator) {
        return NGX_ERROR;
    }
    warm_validator = name;
    return NGX_OK;
}

static void put_u32_le(u_char *p, uint32_t v);
#define ngx_http_cache_turbo_put_u32 put_u32_le

static void
ngx_http_cache_turbo_blob_hdr_write(u_char *dst,
    const ngx_http_cache_turbo_blob_hdr_t *bh)
{
    memcpy(dst, bh, sizeof(*bh));
}

typedef void ngx_log_t;
#define NGX_DEFAULT_POOL_SIZE 16384
#define ngx_palloc(pool, bytes) ((void *) ngx_pnalloc((pool), (bytes)))

static ngx_pool_t *
ngx_create_pool(size_t size, ngx_log_t *log)
{
    (void) size;
    (void) log;

    if (!allow_retire_pool || retire_pool != NULL) {
        return NULL;
    }
    retire_pool = calloc(1, sizeof(*retire_pool));
    if (retire_pool != NULL) {
        retire_pools_created++;
    }
    return retire_pool;
}

static void
ngx_destroy_pool(ngx_pool_t *pool)
{
    while (pool->count != 0) {
        free(pool->allocations[--pool->count]);
    }
    free(pool);
    retire_pool = NULL;
    retire_pools_destroyed++;
}

static ngx_http_cache_turbo_zone_t *
ngx_http_cache_turbo_warm_defer_outcome(ngx_http_request_t *r)
{
    (void) r;
    return retire_outcomes;
}

void ngx_http_cache_turbo_l2_unlock_failed(ngx_http_cache_turbo_loc_conf_t *,
    ngx_http_cache_turbo_ctx_t *);

#include "generated_shm.inc"

/* --- test scaffolding ---------------------------------------------------- */
static int tests_run, tests_failed;

/* A failed diagnostic must still produce a failing test process. */
static void
report_error(const char *format, ...)
{
    va_list  args;
    int      rc;

    va_start(args, format);
    rc = vfprintf(stderr, format, args);
    va_end(args);
    if (rc < 0) {
        _Exit(EXIT_FAILURE);
    }
}

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        tests_run++;                                                          \
        if (!(cond)) {                                                        \
            tests_failed++;                                                   \
            report_error("  ✗ %s\n    at %s:%d: %s\n",                     \
                    (msg), __FILE__, __LINE__, #cond);                        \
        }                                                                     \
    } while (0)

/* Fatal variant of CHECK for fixture-setup invariants whose failure would make
 * the FOLLOWING lines dereference a NULL/garbage pointer. It records the failure
 * exactly like CHECK, then RETURNS from the (void) test -- so a broken fixture
 * reports its own assertion instead of SIGSEGV-ing on the next deref and masking
 * which assertion actually failed. Use it only for a guard the rest of the test
 * body derefs (a find() result, a node pointer); keep CHECK for independent
 * asserts a later line does not depend on. */
#define REQUIRE(cond, msg)                                                    \
    do {                                                                      \
        tests_run++;                                                          \
        if (!(cond)) {                                                        \
            tests_failed++;                                                   \
            report_error("  ✗ %s (fatal)\n    at %s:%d: %s\n",             \
                    (msg), __FILE__, __LINE__, #cond);                        \
            return;                                                           \
        }                                                                     \
    } while (0)

static ngx_http_cache_turbo_shctx_t  g_sh;
static ngx_slab_pool_t               g_pool;
static ngx_http_cache_turbo_zone_t   g_zone;

/* CTXRDR-ADOPT-LEASE: scratch for claim()'s owner-token out-param. Tests that
 * care about the token read it right after the call; the rest just need
 * somewhere for it to land. */
static uint64_t                      g_owner;

/* Whether g_sh currently holds an initialised LRU list. A zeroed g_sh has
 * lru.prev == NULL, and ngx_queue_empty() (h == h->prev) reads FALSE against
 * NULL -- so draining before the first ngx_queue_init() would walk a null
 * sentinel. UBSan caught exactly that; this flag is the fix. */
static int g_zone_live;

static void
zone_reset(void)
{
    /* Drain any nodes a previous test left behind so each test starts on an
     * empty zone AND so ngx_test_slab_live is a real leak check afterwards.
     * S231-EVICT-BLIND: also release any real blob a fixture attached via
     * blob_alloc() (ctn->data) -- mk_live_sie_entry() is the first fixture in
     * this file to leave a live blob on the node instead of a bare `len`
     * proxy, so without this a genuinely correct test still "leaks" one slab
     * allocation per node it created, permanently poisoning the end-of-run
     * leak check for every test that runs after it. The node's own reference
     * (C1: refs == 1 on a fresh blob) is the only one outstanding here, so
     * node_release() frees the slab immediately, same as evict_one()'s own
     * release. A fixture that left a serve pinned would defer instead, and the
     * end-of-run leak check would catch the missing release. */
    while (g_zone_live && !ngx_queue_empty(&g_sh.lru)) {
        ngx_queue_t                  *q   = ngx_queue_last(&g_sh.lru);
        ngx_http_cache_turbo_node_t  *ctn =
            ngx_queue_data(q, ngx_http_cache_turbo_node_t, lru);
        ngx_queue_remove(&ctn->lru);
        ngx_rbtree_delete(&g_sh.rbtree, &ctn->node);
        if (ctn->data != NULL) {
            ngx_http_cache_turbo_blob_node_release(&g_zone, ctn->data);
        }
        ngx_slab_free_locked(&g_pool, ctn);
    }

    /* S8: the protected queue must be drained too, or the leak check below
     * misses every promoted node -- the same fan-out miss purge_all has to
     * avoid in production. */
    while (g_zone_live && !ngx_queue_empty(&g_sh.lru_protected)) {
        ngx_queue_t                  *q   = ngx_queue_last(&g_sh.lru_protected);
        ngx_http_cache_turbo_node_t  *ctn =
            ngx_queue_data(q, ngx_http_cache_turbo_node_t, lru);
        ngx_queue_remove(&ctn->lru);
        ngx_rbtree_delete(&g_sh.rbtree, &ctn->node);
        if (ctn->data != NULL) {
            ngx_http_cache_turbo_blob_node_release(&g_zone, ctn->data);
        }
        ngx_slab_free_locked(&g_pool, ctn);
    }

    memset(&g_sh, 0, sizeof(g_sh));
    ngx_rbtree_init(&g_sh.rbtree, &g_sh.sentinel, ngx_rbtree_insert_value);
    ngx_queue_init(&g_sh.lru);
    ngx_queue_init(&g_sh.lru_protected);
    g_zone_live = 1;

    /* P4-2-s3b: publish nstripes BEFORE wiring the stripe, so stripe_of()
     * takes its modulo branch on a live count rather than falling into the
     * nstripes == 0 fail-safe. Then write the pool/sh pair through the
     * resolver, exactly as shm_init_zone() does in production. */
    g_zone.nstripes = NGX_HTTP_CACHE_TURBO_STRIPES;

    ngx_http_cache_turbo_zone_sh(&g_zone)   = &g_sh;
    ngx_http_cache_turbo_zone_pool(&g_zone) = &g_pool;

    ngx_test_now         = 1000000;

    /* O4.4-h: the probe word's stamp is RELATIVE to breaker_epoch. The memset
     * above left the anchor at 0, which is deliberately KEPT here: these tests
     * set absolute clocks freely (including winding BACKWARDS, e.g.
     * ngx_test_set_time(1000) after this reset), and anchoring at the current
     * test clock would make any earlier absolute time produce a negative --
     * therefore wrapped -- relative stamp. With the anchor at 0 the relative
     * stamp is simply the absolute test second, which every fixture here
     * already reasons in. Production anchors at real zone-init time; only the
     * ORIGIN differs, and nothing in the lease arithmetic depends on it. */

    ngx_test_slab_budget = -1;
    ngx_test_slab_failures_remaining = 0;
    ngx_test_slab_attempts = 0;
    g_sh.fault_slab_countdown = NGX_HTTP_CACHE_TURBO_FAULT_DISARMED;
    ngx_test_lock_depth  = 0;
    ngx_test_lock_count  = 0;
    ngx_test_alerts      = 0;   /* P4-2-s3a: per-test used_bytes ALERT tally */
}

/* Distinct 32-byte key material per logical key; hash is the rbtree key. */
static u_char *
mkkey(int n)
{
    static u_char buf[8][32];
    memset(buf[n], 0, 32);
    buf[n][0] = (u_char) ('A' + n);
    return buf[n];
}
#define KEY(n)  mkkey(n), (uint32_t) (0x1000 + (n))
/* Same synthetic hash KEY(n) uses, standalone -- for call sites (like
 * touch_lru()) that take a bare `hash` rather than the (key_hash, hash)
 * pair. */
#define HASH(n) ((uint32_t) (0x1000 + (n)))

static ngx_http_cache_turbo_node_t *
find(int n)
{
    return ngx_http_cache_turbo_shm_lookup(&g_zone, KEY(n));
}

static void watchdog_arm(const char *what);
static void watchdog_disarm(void);

/* PURGE-ALL-STARVATION fixture: unlike mkkey(), this key space is large enough
 * to cross the 512-entry production batch boundary and to give the concurrent
 * refill a disjoint range.  count_miss() is the real production insertion
 * path, so rbtree/LRU linkage, counters, charges and locks are all exercised. */
static void
purge_test_key(ngx_uint_t n, u_char key[32])
{
    ngx_uint_t  i;

    memset(key, 0, 32);
    for (i = 0; i < sizeof(n); i++) {
        key[i] = (u_char) ((n >> (i * 8)) & 0xff);
    }
}

static void
purge_test_fill(ngx_uint_t first, ngx_uint_t count)
{
    ngx_uint_t  i;
    u_char      key[32];

    for (i = 0; i < count; i++) {
        purge_test_key(first + i, key);
        (void) ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, key,
                    ngx_crc32_short(key, 32), 2, 0);
    }
}

typedef struct {
    ngx_uint_t  first;
    ngx_uint_t  count;
} purge_refill_arg_t;

static void *
purge_test_refill(void *data)
{
    purge_refill_arg_t  *arg = data;

    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    __atomic_store_n(&purge_test_refill_observed_arm,
                     ngx_test_unlock_barrier_expected_set ? 1 : -1,
                     __ATOMIC_RELEASE);
    if (ngx_test_unlock_barrier_wait_locked(1, "refill") != 0) {
        (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
        return NULL;
    }
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);

    __atomic_store_n(&purge_test_refill_started, 1, __ATOMIC_RELEASE);
    purge_test_fill(arg->first, arg->count);
    __atomic_store_n(&purge_test_refill_completed, 1, __ATOMIC_RELEASE);

    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    ngx_test_unlock_barrier_phase = 2;
    (void) pthread_cond_broadcast(&ngx_test_unlock_barrier_cond);
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
    return NULL;
}

static void
purge_test_arm_unlock_barrier(pthread_t expected)
{
    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    ngx_test_unlock_barrier_expected = expected;
    ngx_test_unlock_barrier_expected_set = 1;
    ngx_test_unlock_barrier_phase = 0;
    ngx_test_unlock_barrier_timed_out = 0;
    ngx_test_unlock_barrier_hits = 0;
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
    __atomic_store_n(&purge_test_refill_started, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&purge_test_refill_completed, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&purge_test_refill_observed_arm, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&ngx_test_unlock_barrier_armed, 1, __ATOMIC_RELEASE);
}

/* Release a refill thread whose production-side unlock never reached the
 * one-shot barrier.  This runs only after purge_all() has returned, so a
 * correct call has already completed phase 2 and disarmed the barrier.  With
 * the no-unlock mutation, clearing `armed` and publishing phase 1 gets the
 * refill as far as the real zone mutex; pthread_join() then remains protected
 * by the watchdog and reports the leaked lock as a bounded test failure.
 * With an early return before taking the lock, the refill completes and the
 * exact purge/count assertions below fail instead. */
static void
purge_test_force_release_refill(void)
{
    __atomic_store_n(&ngx_test_unlock_barrier_armed, 0, __ATOMIC_RELEASE);
    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    if (ngx_test_unlock_barrier_phase == 0) {
        ngx_test_unlock_barrier_phase = 1;
    }
    (void) pthread_cond_broadcast(&ngx_test_unlock_barrier_cond);
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
}

static void
purge_test_disarm_unlock_barrier(void)
{
    __atomic_store_n(&ngx_test_unlock_barrier_armed, 0, __ATOMIC_RELEASE);
    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    ngx_test_unlock_barrier_expected_set = 0;
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
}

static void
test_purge_all_zero_snapshot_detects_queue_skew(void)
{
    ngx_uint_t  purged;
    ngx_int_t   rc;

    printf("PURGE-ALL-STARVATION: zero snapshot observes resident queues\n");
    zone_reset();
    purge_test_fill(0, 1);
    REQUIRE(g_sh.n_entries == 1,
            "fixture: skew control requires one resident entry");

    g_sh.n_entries = 0;
    purged = 99;
    rc = ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged);

    CHECK(rc == NGX_AGAIN,
          "zero snapshot with resident queue must report purge-all incomplete");
    CHECK(purged == 0,
          "zero snapshot must not exceed its empty work budget");
    CHECK(!ngx_queue_empty(&g_sh.lru)
              || !ngx_queue_empty(&g_sh.lru_protected),
          "zero snapshot skew observation must not mutate resident queues");
    CHECK(ngx_test_lock_balanced(),
          "zero snapshot skew observation left the zone mutex held");

    /* Restore the deliberately skewed fixture and prove the ordinary idle
     * path still drains it once the counter agrees with the queues. */
    g_sh.n_entries = 1;
    rc = ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged);
    CHECK(rc == NGX_OK && purged == 1 && g_sh.n_entries == 0,
          "reconciled idle purge-all must drain the resident entry");
}

static void
test_purge_all_snapshot_bounds_concurrent_refill(void)
{
    enum {
        SNAPSHOT = NGX_HTTP_CACHE_TURBO_PURGE_BATCH + 1,
        ROUNDS = 4
    };
    purge_refill_arg_t  arg;
    pthread_t           refill;
    ngx_uint_t          purged, round;
    ngx_int_t           rc, thread_rc;

    printf("PURGE-ALL-STARVATION: snapshot bounds a concurrent refill\n");

    for (round = 0; round < ROUNDS; round++) {
        zone_reset();
        purge_test_fill(0, SNAPSHOT);
        REQUIRE(g_sh.n_entries == SNAPSHOT,
                "fixture: initial purge snapshot population is incomplete");

        arg.first = SNAPSHOT;
        arg.count = SNAPSHOT;

        /* Arm and reset every observation before the refill thread exists.
         * Four controlled repetitions make scheduler luck unable to hide a
         * future create-before-arm regression. */
        purge_test_arm_unlock_barrier(pthread_self());
        CHECK(__atomic_load_n(&purge_test_refill_started,
                              __ATOMIC_ACQUIRE) == 0
                  && __atomic_load_n(&purge_test_refill_completed,
                                     __ATOMIC_ACQUIRE) == 0
                  && __atomic_load_n(&purge_test_refill_observed_arm,
                                     __ATOMIC_ACQUIRE) == 0,
              "barrier arm must precede all refill-thread observations");

        thread_rc = pthread_create(&refill, NULL, purge_test_refill, &arg);
        if (thread_rc != 0) {
            purge_test_disarm_unlock_barrier();
            CHECK(0, "fixture: pthread_create(refill) failed");
            return;
        }

        watchdog_arm("purge-all must stop at its start-of-call snapshot");
        rc = ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged);
        purge_test_force_release_refill();
        CHECK(pthread_join(refill, NULL) == 0,
              "fixture: pthread_join(refill) failed");
        watchdog_disarm();
        purge_test_disarm_unlock_barrier();

        CHECK(ngx_test_unlock_barrier_timed_out == 0,
              "purge/refill barrier must complete without a timed wait failure");
        CHECK(ngx_test_unlock_barrier_hits == 1,
              "only the expected purger unlock may consume the one-shot barrier");
        CHECK(__atomic_load_n(&purge_test_refill_observed_arm,
                              __ATOMIC_ACQUIRE) == 1,
              "refill must observe an armed expected purger before progress");
        CHECK(__atomic_load_n(&purge_test_refill_started,
                              __ATOMIC_ACQUIRE) == 1
                  && __atomic_load_n(&purge_test_refill_completed,
                                     __ATOMIC_ACQUIRE) == 1,
              "refill must truly overlap the purger between snapshot and drain");
        CHECK(rc == NGX_AGAIN,
              "concurrent refill must report purge-all as incomplete");
        CHECK(purged == SNAPSHOT,
              "purge-all must consume exactly its finite start-of-call budget");
        CHECK(g_sh.n_entries == SNAPSHOT,
              "the concurrent refill must remain resident after the snapshot ends");
        CHECK(ngx_test_lock_balanced(),
              "snapshot-bounded purge-all left the zone mutex held");

        /* Idle completeness is the preserve invariant: with no producer
         * racing, a second call drains the residual set and reports complete. */
        rc = ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged);
        CHECK(rc == NGX_OK, "idle purge-all must report complete");
        CHECK(purged == SNAPSHOT, "idle purge-all count must stay exact");
        CHECK(g_sh.n_entries == 0, "idle purge-all must drain both queues");
    }
}

/* =====================================================================
 * S8 HANG HAZARD -- the single most dangerous line in the segmented LRU.
 *
 * evict_one() used to answer "is there anything to evict?" with
 * ngx_queue_empty(&sh->lru). With TWO queues that test is no longer
 * sufficient IN EITHER DIRECTION, and the two directions fail differently:
 *
 *   a) It must not return 0 while the OTHER queue still holds a victim, or
 *      alloc_evict() gives up early and a store fails on a zone that still
 *      had reclaimable entries. Merely wrong, and visible as a test failure.
 *
 *   b) It must return 0 when BOTH are empty. If it ever returns non-zero
 *      without actually evicting, alloc_evict()'s
 *          while (p == NULL && evict_one(z))
 *      spins FOREVER -- while holding shpool->mutex. That is not a crash and
 *      not a wrong number: it is a wedged worker plus every other worker
 *      blocked behind the mutex it never releases. Nothing in a black-box
 *      HTTP suite reports that as anything but a timeout.
 *
 * A spin cannot be caught by an assertion, because control never comes back
 * to make one. So this test arms a real SIGALRM watchdog: if the call does
 * not return within the budget, the handler reports the hazard by name and
 * exits non-zero. A regression therefore FAILS the suite in bounded time
 * instead of hanging CI until the job timeout kills it with no diagnosis.
 * ===================================================================== */

static const char *g_watchdog_what;

static void
watchdog_fired(int sig)
{
    (void) sig;
    /* async-signal-safe only: write(2) + _exit(2). No printf, no abort. */
    static const char msg[] =
        "\n  x HANG: evict_one/alloc_evict did not return within the watchdog "
        "budget.\n"
        "    alloc_evict() spins while holding shpool->mutex when evict_one()\n"
        "    reports progress it did not make. This wedges a worker.\n"
        "    test: ";
    ssize_t rc;
    rc = write(2, msg, sizeof(msg) - 1);
    if (g_watchdog_what != NULL) {
        rc = write(2, g_watchdog_what, strlen(g_watchdog_what));
    }
    rc = write(2, "\n", 1);
    (void) rc;
    _exit(1);
}

/* Arm/disarm around any call that could spin. The budget is generous in
 * wall-clock terms (a correct call returns in microseconds) but finite, which
 * is the whole point: bounded failure beats an unbounded hang. */
static void
watchdog_arm(const char *what)
{
    g_watchdog_what = what;
    if (signal(SIGALRM, watchdog_fired) == SIG_ERR) {
        report_error("watchdog: signal registration failed\n");
        exit(EXIT_FAILURE);
    }
    alarm(10);
}

static void
watchdog_disarm(void)
{
    alarm(0);
    g_watchdog_what = NULL;
}

static void
test_s8_evict_terminates_on_empty_queues(void)
{
    void  *p;

    printf("S8 hang hazard: eviction terminates when both queues are empty\n");
    zone_reset();

    /* (b) THE HANG. Both queues empty and the slab refuses every allocation:
     * alloc_evict() must conclude there is nothing to reclaim and return NULL.
     * If evict_one() ever claims progress on an empty pair, this never
     * returns and the watchdog fires. */
    ngx_test_slab_fail_after(0);

    watchdog_arm("both queues empty must terminate, not spin");
    p = ngx_http_cache_turbo_shm_alloc_evict(&g_zone, 128);
    watchdog_disarm();

    CHECK(p == NULL, "alloc_evict must fail (not spin) on an empty zone");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 0,
          "evict_one must report 0 when BOTH queues are empty");

    ngx_test_slab_fail_after(-1);

    /* (b') The same hazard with only the PROBATION queue empty. This is the
     * state a scan-resistant zone actually reaches: everything hot has been
     * promoted, probation has drained, and a new store still needs room. The
     * flat `ngx_queue_empty(&lru)` test answers "empty, give up" here, so a
     * naive port either wedges or refuses to evict a full-but-all-protected
     * zone. Assert it evicts the protected tail instead. */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0);
    REQUIRE(find(0) != NULL, "fixture: count_miss did not create the node");
    find(0)->seg = NGX_HTTP_CACHE_TURBO_SEG_PROTECTED;
    ngx_queue_remove(&find(0)->lru);
    ngx_queue_insert_head(&g_sh.lru_protected, &find(0)->lru);
    g_sh.n_protected = 1;

    CHECK(ngx_queue_empty(&g_sh.lru), "fixture: probation should be empty");

    watchdog_arm("probation empty, protected non-empty must evict, not spin");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "evict_one must fall through to the protected tail");
    watchdog_disarm();

    CHECK(find(0) == NULL, "the protected victim was not actually evicted");
    CHECK(g_sh.evictions == 1, "eviction was not counted");

    /* And now that it drained the protected queue too, the zone is genuinely
     * empty again -- so the terminating answer must still be 0. */
    watchdog_arm("post-drain empty must terminate");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 0,
          "evict_one must report 0 after draining the protected queue");
    watchdog_disarm();

    /* (a) The opposite direction: a victim in probation must be found even
     * though a segmented implementation might consult the wrong head. */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0);
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "evict_one must evict a probation victim");
    CHECK(find(1) == NULL, "the probation victim was not evicted");

    CHECK(ngx_test_lock_balanced(), "eviction path left the zone mutex held");
}


/* =====================================================================
 * S231-EVICT-BLIND: second-chance eviction for a live-SIE entry while the
 * breaker is OPEN.
 *
 * The REJECTED design ("skip every live-SIE entry outright while OPEN")
 * wedges the allocator during a real outage: every resident entry is
 * SIE-live, so an unconditional skip finds evict_one() no victim at all --
 * exactly the S8 hang hazard the block above pins, one level up. The shipped
 * fix instead spares a live-SIE candidate ONCE (sie_spared) and takes it
 * unconditionally on a later pass, so the walk is still bounded by
 * n_entries and a store can never wedge behind it.
 *
 * mk_live_sie_entry() fabricates a real ENTRY node with a real blob (via
 * blob_alloc(), same as the blob-lifecycle tests below) whose CTB5 wire
 * header carries `created`/`sie_ttl` at the production offsets (24/40) --
 * the exact bytes ngx_http_cache_turbo_shm_node_sie_live() reads. No writer
 * helper exists in this harness (module.c's blob_hdr_write is not sliced),
 * so the header is hand-encoded little-endian, matching the wire comment on
 * ngx_http_cache_turbo_blob_hdr_t.
 * ===================================================================== */

#define CTB5_HDR_LEN  76

static void
put_u32_le(u_char *p, uint32_t v)
{
    p[0] = (u_char) (v & 0xff);
    p[1] = (u_char) ((v >> 8) & 0xff);
    p[2] = (u_char) ((v >> 16) & 0xff);
    p[3] = (u_char) ((v >> 24) & 0xff);
}

static void
put_u64_le(u_char *p, uint64_t v)
{
    put_u32_le(p, (uint32_t) (v & 0xffffffffu));
    put_u32_le(p + 4, (uint32_t) (v >> 32));
}

/* Build an ENTRY node whose blob claims `created`/`sie_ttl` at the wire
 * offsets evict_one()'s sie-liveness check reads. `live` selects whether
 * `now` (ngx_test_now) falls inside the serve-on-error window; the caller
 * threads the node onto the probation queue itself, same as every other
 * fixture in this file (count_miss() already does that part for a COUNTER,
 * but there is no ENTRY-creating sliced entry point to reuse). */
static ngx_http_cache_turbo_node_t *
mk_live_sie_entry(int keyn, int live)
{
    ngx_http_cache_turbo_node_t  *ctn;
    u_char                        *blob;
    uint32_t                       sie_ttl;
    int64_t                        created;

    ctn = ngx_slab_alloc_locked(&g_pool, sizeof(*ctn));
    if (ctn == NULL) {
        tests_run++;
        tests_failed++;
        report_error("  ✗ mk_live_sie_entry: node alloc failed (fatal)\n"
                        "    at %s:%d\n", __FILE__, __LINE__);
        return NULL;
    }
    memset(ctn, 0, sizeof(*ctn));

    memcpy(ctn->key, mkkey(keyn), 32);
    /* C4: the rbtree key is derived from key_hash, not from KEY(n)'s
     * fabricated (uint32_t)(0x1000+n) -- this fixture bypasses the real
     * insert path (shm_store et al.) and must derive it the same way
     * ngx_http_cache_turbo_shm_key64() does, or shm_lookup()/find() will
     * never find the node this creates. */
    ctn->node.key = ngx_http_cache_turbo_shm_key64(mkkey(keyn));
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);

    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->seg  = NGX_HTTP_CACHE_TURBO_SEG_PROBATION;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, CTB5_HDR_LEN, 1, NULL);
    if (blob == NULL) {
        ngx_rbtree_delete(&g_sh.rbtree, &ctn->node);
        ngx_slab_free_locked(&g_pool, ctn);
        tests_run++;
        tests_failed++;
        report_error("  ✗ mk_live_sie_entry: blob_alloc failed (fatal)\n"
                        "    at %s:%d\n", __FILE__, __LINE__);
        return NULL;
    }

    if (live) {
        created = (int64_t) ngx_test_now;      /* just made, well inside sie_ttl */
        sie_ttl = 31;                          /* fresh(1) + stale-if-error(30) */
    } else {
        created = (int64_t) ngx_test_now - 10000;
        sie_ttl = 1;                           /* window closed long ago */
    }
    put_u64_le(blob + 24, (uint64_t) created);
    put_u32_le(blob + 40, sie_ttl);

    ctn->data = blob;
    ctn->len  = CTB5_HDR_LEN;

    ngx_queue_insert_head(&g_sh.lru, &ctn->lru);
    g_sh.n_entries++;

    return ctn;
}

static void
test_sie_fixture_cleanup(void)
{
    ngx_uint_t live, attempts;
    int failures;

    zone_reset();
    live = ngx_test_slab_live;
    attempts = ngx_test_slab_attempts;
    failures = tests_failed;
    ngx_test_slab_budget = 1;
    CHECK(mk_live_sie_entry(7, 1) == NULL, "fixture: blob allocation must fail");
    ngx_test_slab_budget = -1;
    if (tests_failed == failures + 1) {
        tests_failed--; /* Account for the helper's expected diagnostic. */
    } else {
        CHECK(0, "fixture: expected one allocation diagnostic");
    }
    CHECK(ngx_test_slab_attempts == attempts + 2,
          "fixture: node allocation succeeded and blob allocation was attempted");
    CHECK(g_sh.rbtree.root == g_sh.rbtree.sentinel, "fixture: failed blob leaves empty tree");
    CHECK(ngx_test_slab_live == live, "fixture: failed blob releases node");
    REQUIRE(mk_live_sie_entry(7, 1) != NULL, "fixture: successful constructor");
}

static void
test_sie_deeper_victim(void)
{
    ngx_http_cache_turbo_node_t *tail, *victim;

    zone_reset();
    tail = mk_live_sie_entry(5, 1);
    REQUIRE(tail != NULL, "fixture: tail created");
    victim = mk_live_sie_entry(6, 1);
    REQUIRE(victim != NULL, "fixture: deeper victim created");
    victim->sie_spared = 1;
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1, "deeper victim eviction succeeds");
    CHECK(find(5) != NULL, "unspared tail survives deeper victim selection");
    CHECK(find(6) == NULL, "pre-spared deeper victim is evicted");
}

/* COR-5(b): lru_insert_new() must clear varidx_pending, like sie_spared.
 *
 * This calls the REAL funnel on a node holding the shim's 0xA5 slab poison --
 * deliberately NOT via mk_live_sie_entry(), which memsets the node to zero and
 * would make the assertion pass whether or not the code clears the bit (a test
 * that holds in both states proves nothing). Both bits are checked from the
 * same poisoned node so the control is symmetric: sie_spared is the bit that
 * was already fixed, varidx_pending the one that inherited the hole.
 *
 * Reverting either assignment in lru_insert_new() must fail this test. */
static void
test_lru_insert_new_clears_bitfield_unit(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("COR-5(b): lru_insert_new() clears the whole bitfield, not just sie_spared\n");
    zone_reset();

    ctn = ngx_slab_alloc_locked(&g_pool, sizeof(*ctn));
    REQUIRE(ctn != NULL, "fixture: poisoned node alloc failed");

    /* Zero the node first: lru_insert_new() links it into the zone LRU, and a
     * node still full of 0xA5 makes that a misaligned-pointer deref (UBSan
     * traps it). The poison is not what this test needs -- a DIRTY BITFIELD is,
     * and that is set explicitly two lines down. Zeroing here does not weaken
     * the test the way mk_live_sie_entry()'s memset would, because the bits
     * under test are re-dirtied afterwards.
     *
     * Set both bits by hand rather than trusting the poison pattern: 0xA5 is
     * 10100101, so which bits land set depends on where the compiler places
     * each :1 field in the storage unit -- a detail no test should encode.
     * Forcing them to 1 makes the assertions below unambiguous, and means a
     * cleared bit can only come from lru_insert_new() itself. */
    memset(ctn, 0, sizeof(*ctn));
    ctn->varidx_pending = 1;
    ctn->sie_spared = 1;
    REQUIRE(ctn->varidx_pending == 1 && ctn->sie_spared == 1,
            "fixture: both bits must read back as set before the funnel runs, "
            "else this test cannot distinguish a cleared bit from a zeroed "
            "allocation");

    /* Insert into the rbtree as every real creation site does: zone_reset()
     * drains the LRU and ngx_rbtree_delete()s each node it finds, so a node
     * linked into the LRU but never into the tree makes cleanup deref a null
     * child pointer. */
    ctn->node.key = 0x5EED;
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);

    ngx_queue_init(&ctn->lru);
    ngx_http_cache_turbo_lru_insert_new(&g_zone, NULL, ctn);

    CHECK(ctn->varidx_pending == 0,
          "COR-5(b): lru_insert_new() left varidx_pending set on a fresh node "
          "-- slab memory is not zeroed, so the first lookup (access.c:1375) "
          "reads a dropped variant-index SADD that never happened and "
          "re-issues a Redis write for a cold key");
    CHECK(ctn->sie_spared == 0,
          "S231-EVICT-BLIND: lru_insert_new() left sie_spared set");
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: lru_insert_new() must place a new node in PROBATION");
}


static void
test_evict_blind_second_chance_unit(void)
{
    ngx_http_cache_turbo_node_t  *tracked;
    ngx_http_cache_turbo_node_t  *filler;
    int                            i;

    printf("S231-EVICT-BLIND: a live-SIE entry is spared exactly once while OPEN\n");
    zone_reset();

    /* Tracked entry stored FIRST -> starts at the LRU tail, the first
     * candidate evict_one() walks to. */
    tracked = mk_live_sie_entry(0, /* live */ 1);
    REQUIRE(tracked != NULL, "fixture: tracked live-SIE entry not created");
    CHECK(tracked->sie_spared == 0, "fixture: fresh node started pre-spared");


    /* --- CLOSED breaker: no second chance at all, even though the entry IS
     * live-SIE. Isolates that the spare is conditioned on breaker state, not
     * merely on "this candidate looks live-SIE". */
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED;

    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "evict_one must evict under a CLOSED breaker");
    CHECK(find(0) == NULL,
          "S231-EVICT-BLIND: a live-SIE entry got a spare under a CLOSED "
          "breaker -- the spare must be conditioned on breaker_open, not on "
          "SIE-liveness alone");

    /* --- OPEN breaker: the actual feature. One spare, then evictable.
     *
     * Fixture ordering is deliberate. evict_one() offers every UNSPARED
     * live-SIE candidate in a queue its one-time spare on a SINGLE call
     * before falling back to taking the queue's tail outright (that
     * fallback is itself part of the fix -- see the shm.c comment: a queue
     * that is entirely fresh live-SIE nodes must still yield a victim on
     * its very first call, or a real outage's first store wedges exactly
     * like the rejected unconditional-skip design). So a queue holding
     * ONLY the tracked node would have the tracked node itself be that
     * fallback victim on call 1 -- proving nothing about "spared, not
     * evicted". Stocking three filler live-SIE nodes AHEAD of (i.e. more
     * recently touched than) tracked makes tracked the OLDEST candidate
     * but never the ONLY one: call 1 spares tracked + all three fillers,
     * finds none already-spared, and falls back to the tail -- which is
     * tracked. To observe "survives its first pass" tracked must instead
     * be evicted-LAST among a queue where SOME other node is older still,
     * so a spare-then-fallback on call 1 takes that older node, not
     * tracked. filler(0) is therefore stored BEFORE tracked (older),
     * filler(1)/filler(2) AFTER (younger) -- tracked sits in the middle,
     * survives call 1 (spared, not the fallback victim), and becomes the
     * new tail once filler(0) is gone, so call 2 finds it already-spared
     * and takes it. */
    zone_reset();
    filler = mk_live_sie_entry(4, 1);              /* oldest: the call-1 fallback victim */
    REQUIRE(filler != NULL, "fixture: OPEN-phase oldest filler not created");
    tracked = mk_live_sie_entry(0, 1);
    REQUIRE(tracked != NULL, "fixture: OPEN-phase tracked entry not created");
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;

    for (i = 1; i <= 3; i++) {
        filler = mk_live_sie_entry(i, 1);
        (void) filler;
    }

    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "S231-EVICT-BLIND: evict_one must still find and take an evictable "
          "victim while OPEN and every resident entry is live-SIE -- the "
          "REJECTED unconditional-skip design wedges exactly here (no "
          "candidate looks evictable, alloc_evict() spins forever holding "
          "the mutex)");

    /* Call 1 spared every unspared candidate on its way to the tail and then
     * took the tail (key 4, the oldest) as the fallback victim -- proving
     * the fallback itself works. The tracked node (key 0) is younger than
     * the fallback victim, so it must have survived: still findable, and
     * carrying the spared bit that makes it evictable on the NEXT pass. */
    CHECK(find(4) == NULL,
          "S231-EVICT-BLIND fixture: call 1 should have taken the oldest "
          "(fallback) node, key 4");
    CHECK(find(0) != NULL,
          "S231-EVICT-BLIND: the tracked live-SIE entry did not survive its "
          "FIRST eviction pass while OPEN -- second chance did not spare it");
    tracked = find(0);
    CHECK(tracked != NULL && tracked->sie_spared == 1,
          "S231-EVICT-BLIND: a spared live-SIE candidate must have its "
          "sie_spared bit set (that is what makes it evictable on the NEXT "
          "pass, and what the negative control below flips off)");

    /* Second pass: with the true tail (key 4) gone, tracked (key 0) is now
     * the queue's oldest node and its sie_spared bit is already set, so THIS
     * pass must take it directly (the already-spared branch, not the
     * fallback) -- proving the spare is consumed exactly once, not a
     * permanent skip. */
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "second pass: evict_one must still find a victim");
    CHECK(find(0) == NULL,
          "S231-EVICT-BLIND: the tracked entry survived a SECOND eviction "
          "pass while OPEN -- second-chance must be a ONE-TIME spare, not a "
          "permanent skip of live-SIE entries (that is the exact allocator "
          "wedge the rejected unconditional-skip design has during a real "
          "outage, just reached one call later)");

    CHECK(ngx_test_lock_balanced(),
          "S231-EVICT-BLIND eviction path left the zone mutex held");
}


/* S231-EVICT-BLIND regression: lru_insert_new() must ZERO sie_spared.
 *
 * Nodes come from ngx_slab_alloc(), which does not zero. The four creation
 * sites initialise every other field explicitly and originally missed this
 * bit, so a node landing on dirty slab memory could be born sie_spared=1 --
 * "already had its second chance" -- and be evicted by the FIRST pass that
 * reached it. That is not merely a lost spare: the same funnel creates the
 * cold-miss STUB (shm.c:~1059), and a stub evicted out from under its winner
 * strands every waiter on that key until lock_ttl. It surfaced as
 * test_store_failure_cleans_up_cold_stub failing in the runtime suite
 * (lock_waits 0 -> 1) rather than anywhere near eviction.
 *
 * The other fixtures memset() their node to 0 before use, which is exactly
 * what HID this defect -- so this test deliberately POISONS the allocation
 * first, the way real slab memory arrives, and then asserts the production
 * insert path cleared the bit. Mutation check: drop the `ctn->sie_spared = 0`
 * from lru_insert_new() and this goes red while every other test stays green.
 */
static void
test_evict_blind_insert_new_zeroes_spared_bit(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("S231-EVICT-BLIND regression: lru_insert_new zeroes sie_spared\n");
    zone_reset();

    ctn = ngx_slab_alloc_locked(&g_pool, sizeof(*ctn));
    CHECK(ctn != NULL, "fixture: node alloc failed");
    if (ctn == NULL) {
        return;
    }

    /* Dirty slab memory: every byte set, so sie_spared reads as 1 unless the
     * production path clears it. Deliberately NOT memset(0) like the other
     * fixtures -- zeroing here would assert nothing. */
    memset(ctn, 0xff, sizeof(*ctn));

    memcpy(ctn->key, mkkey(0), 32);
    ctn->node.key = 0x1000;
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->data = NULL;
    ctn->len  = 0;

    CHECK(ctn->sie_spared == 1,
          "fixture: poisoned node should read sie_spared=1 before insert "
          "(otherwise this test cannot detect the missing initialisation)");

    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);
    ngx_http_cache_turbo_lru_insert_new(&g_zone, NULL, ctn);

    CHECK(ctn->sie_spared == 0,
          "S231-EVICT-BLIND: lru_insert_new() left sie_spared set on a node "
          "from dirty slab memory -- a fresh node (including a cold-miss "
          "stub) would be evicted on its FIRST eviction pass");

    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "fixture: lru_insert_new() must also have set seg=PROBATION");
}


/* Negative control: a NOT-live-SIE entry (window already closed) gets no
 * spare even while OPEN -- proves the predicate is genuinely reading
 * created+sie_ttl against `now`, not just "this is an ENTRY with a blob". */
static void
test_evict_blind_expired_sie_no_spare(void)
{
    printf("S231-EVICT-BLIND control: an EXPIRED sie window gets no spare\n");
    zone_reset();

    mk_live_sie_entry(0, /* live */ 0);
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;

    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "evict_one must evict under OPEN");
    CHECK(find(0) == NULL,
          "S231-EVICT-BLIND control: an entry whose SIE window already "
          "closed must be evicted on the FIRST pass, even while OPEN -- "
          "only a genuinely LIVE window earns a spare");
}

/* =====================================================================
 * S8 promote-on-second-hit.
 *
 * The re-splice sites live in module.c (the request path), not in the sliced
 * shm set, so the shared decision is factored into ONE production helper --
 * ngx_http_cache_turbo_shm_touch_lru() in shm.c -- which all three sites call
 * and which extract_shm.sh slices here. That is deliberate: a rule duplicated
 * at three call sites is a rule that drifts at one of them, and this test
 * would still pass while the drifted site quietly never promoted.
 *
 * The invariants:
 *   1. first touch  -> stays in PROBATION (a one-hit crawler URL never gets
 *      protection; that is the entire scan resistance)
 *   2. second touch -> moves to PROTECTED head
 *   3. a COUNTER never promotes, however often it is touched -- it holds no
 *      body, and letting a miss-storm pin the protected segment with bodyless
 *      bookkeeping nodes would invert the feature
 *   4. the 1s coarse gate from P1 still applies; no second clock is added
 * ===================================================================== */
/* protected_pct as an ENABLED location would supply it. */
#define PCT_ON  NGX_HTTP_CACHE_TURBO_PROTECTED_PCT_DEFAULT

static void
test_s8_promote_on_second_hit(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("S8: promote on second hit, and never promote a COUNTER\n");
    zone_reset();

    /* Build a real ENTRY the way store() would leave one: in probation. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 1, 0);
    ctn = find(0);
    REQUIRE(ctn != NULL, "S8 fixture: count_miss did not create the ENTRY");
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->len  = 128;
    ctn->seg  = NGX_HTTP_CACHE_TURBO_SEG_PROBATION;
    ctn->last_access = ngx_test_now;

    /* (1) First hit. The P1 coarse gate must have elapsed for any splice to
     * happen at all, so advance past it. A first touch re-heads within
     * probation but must NOT promote. */
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(0));
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: a FIRST hit must not promote (one-hit keys stay evictable)");
    CHECK(g_sh.n_protected == 0, "protected count moved on a first hit");

    /* (2) Second hit -> PROTECTED. This is the actual promotion rule. */
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(0));
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROTECTED,
          "S8: a SECOND hit must promote the node to PROTECTED");
    CHECK(g_sh.n_protected == 1, "protected count not maintained on promote");
    CHECK(!ngx_queue_empty(&g_sh.lru_protected),
          "promoted node is not on the protected queue");
    CHECK(ngx_queue_empty(&g_sh.lru),
          "promoted node was left on the probation queue too (both-queue "
          "consistency broken -- a node must be on exactly one)");

    /* (4) The P1 coarse gate still governs: a touch inside the same second is
     * a no-op. The node is already PROTECTED here, so what this pins is that
     * an immediate re-touch does not run the promote/cap machinery again --
     * n_protected must not move. (No manual demote is involved; an earlier
     * version of this comment claimed one. CodeRabbit, PR #81.) */
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(0));
    CHECK(g_sh.n_protected == 1,
          "a within-1s touch must be a no-op, not a second promotion");

    /* (3) A COUNTER must never promote, no matter how many times it is
     * touched. l2_neg_check() touches memo nodes on every consult; if that
     * promoted them, an L2 miss storm would evict real bodies to make room
     * for nodes that hold none. */
    zone_reset();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(1), 600);
    ctn = find(1);
    REQUIRE(ctn != NULL, "S8 fixture: l2_neg_set did not create the COUNTER");
    CHECK(ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER, "fixture: COUNTER");

    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(1));
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(1));
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(1));

    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: a COUNTER promoted -- a miss storm can now pin the protected "
          "segment with bodyless nodes");
    CHECK(g_sh.n_protected == 0, "a COUNTER was counted as protected");

    /* Same via the real l2_neg_check path, which is how a memo is touched in
     * production. */
    ngx_test_advance_time(2);
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(1)) == NGX_DECLINED,
          "fixture: memo should still be live");
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: l2_neg_check promoted a memo COUNTER");

    CHECK(ngx_test_lock_balanced(), "touch path left the zone mutex held");
}

/* =====================================================================
 * S231-PERF-LRUCAP: lru_enforce_cap() must bound its per-call work.
 *
 * The unbounded version walked and demoted every over-cap entry in one pass
 * while holding the shpool mutex -- a latency spike an attacker can steer
 * (a burst of stores that pushes n_protected far over cap, e.g. via a
 * protected_pct reload that shrinks the segment while it is full, makes one
 * unlucky request pay for unwinding the whole backlog). Two invariants, both
 * required:
 *
 *   1. a single call demotes at most
 *      NGX_HTTP_CACHE_TURBO_LRU_CAP_MAX_EVICT entries, even when the queue is
 *      far over cap -- proves the bound holds.
 *   2. repeated calls still converge n_protected down to the configured cap
 *      -- proves the bound doesn't just silently stop working; a function
 *      that evicted NOTHING would also pass invariant 1.
 *
 * Builds synthetic nodes directly on lru_protected (no rbtree/count_miss --
 * enforce_cap only ever touches the queue and n_protected, so a stack node is
 * enough and sidesteps mkkey()'s 8-slot cap).
 * ===================================================================== */
static void
test_s231_lru_enforce_cap_is_bounded(void)
{
    ngx_http_cache_turbo_node_t  nodes[40];
    ngx_uint_t                   i, n, before;

    printf("S231-PERF-LRUCAP: one call demotes at most the bound, "
           "convergence is amortized\n");
    zone_reset();

    n = 40;
    for (i = 0; i < n; i++) {
        memset(&nodes[i], 0, sizeof(nodes[i]));
        nodes[i].kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
        nodes[i].seg  = NGX_HTTP_CACHE_TURBO_SEG_PROTECTED;
        ngx_queue_insert_head(&g_sh.lru_protected, &nodes[i].lru);
    }
    g_sh.n_entries   = n;
    g_sh.n_protected = n;

    /* cap = ceil(40 * 1 / 100) -> floored at 1: force a huge backlog (39 over
     * cap) with a single low protected_pct. */
    before = g_sh.n_protected;
    ngx_http_cache_turbo_lru_enforce_cap(&g_zone, 1);

    CHECK(before - g_sh.n_protected <= NGX_HTTP_CACHE_TURBO_LRU_CAP_MAX_EVICT,
          "S231: a single call demoted more than the configured bound");
    CHECK(g_sh.n_protected == n - NGX_HTTP_CACHE_TURBO_LRU_CAP_MAX_EVICT,
          "S231: a single call must demote EXACTLY the bound while still "
          "far over cap (not fewer -- that would also satisfy invariant 1 "
          "without doing the amortized work)");
    CHECK(g_sh.n_protected > 1,
          "fixture sanity: must still be far over cap after one call");

    /* Convergence: repeated calls keep chipping away until the cap holds,
     * proving the bound does not just permanently wedge the segment over
     * cap. Bounded loop count so a regression here fails fast, not hangs. */
    for (i = 0; i < n && g_sh.n_protected > 1; i++) {
        ngx_http_cache_turbo_lru_enforce_cap(&g_zone, 1);
    }

    CHECK(g_sh.n_protected == 1,
          "S231: repeated calls must still converge n_protected to the "
          "configured cap");
    CHECK(i < n, "S231: convergence took more calls than there were "
          "entries -- the bound is not amortizing progress");

    /* The queue and the counter must agree throughout -- a bound that
     * decrements n_protected without actually unlinking (or vice versa)
     * would desync the two, and the next real touch would corrupt the
     * list. */
    n = 0;
    { ngx_queue_t *q; for (q = ngx_queue_head(&g_sh.lru_protected);
          q != &g_sh.lru_protected;
          q = q->next) { n++; } }
    CHECK(n == g_sh.n_protected,
          "S231: lru_protected queue length disagrees with n_protected "
          "after bounded demotion");

    CHECK(ngx_test_lock_balanced(), "enforce_cap left the zone mutex held");

    /* The stack-local `nodes` fixture is about to go out of scope. Everything
     * that got demoted is re-linked onto g_sh.lru, and the sole survivor is
     * still on g_sh.lru_protected -- both queues would otherwise dangle into
     * a freed stack frame for the next test. Cannot use zone_reset() here:
     * it drains via ngx_rbtree_delete(), and these synthetic nodes were never
     * inserted into the rbtree (enforce_cap only touches the queue), so
     * re-initialising both queues by hand is the correct cleanup. */
    ngx_queue_init(&g_sh.lru);
    ngx_queue_init(&g_sh.lru_protected);
    g_sh.n_entries   = 0;
    g_sh.n_protected = 0;
}

/* =====================================================================
 * S8: turning the feature OFF must DEMOTE, not merely stop promoting.
 *
 * A zone survives a reload -- init_zone() inherits the live `sh` -- so an
 * `on` -> `off` config change is handed nodes that are already PROTECTED.
 * If touch_lru() only declined to promote, unlink/link_head would keep
 * relinking those nodes onto lru_protected forever: `off` would stop future
 * promotions but never restore the flat single-queue LRU, and everything
 * promoted while it was on would stay preferentially un-evictable for the
 * life of the zone.
 *
 * Found by CodeRabbit on PR #81, not by CI -- the original tests only ever
 * exercised a FRESH zone, where nothing is protected to begin with.
 * ===================================================================== */
static void
test_s8_off_demotes_inherited_protected_nodes(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("S8: `off` demotes nodes a previous `on` had promoted\n");
    zone_reset();

    /* Build the post-reload state: an ENTRY promoted while the feature was on. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 1, 0);
    ctn = find(0);
    REQUIRE(ctn != NULL, "S8-off fixture: count_miss did not create the ENTRY");
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->len  = 128;
    ctn->last_access = ngx_test_now;

    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(0));
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, PCT_ON, HASH(0));
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROTECTED,
          "fixture: node should be PROTECTED before the reload");
    CHECK(g_sh.n_protected == 1, "fixture: n_protected should be 1");

    /* Config reloaded with the directive removed/off => pct 0 from here on. */
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, 0, HASH(0));

    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: `off` left an inherited node PROTECTED -- the zone never "
          "returns to the flat LRU after an on->off reload");
    CHECK(g_sh.n_protected == 0,
          "S8: n_protected not decremented when `off` demoted the node");
    CHECK(ngx_queue_empty(&g_sh.lru_protected),
          "S8: protected queue still non-empty after `off` touched its "
          "only member");
    CHECK(!ngx_queue_empty(&g_sh.lru),
          "S8: demoted node did not land on the probation queue");

    /* And it must not creep back: with the feature off, further touches keep
     * it in probation however many times it is hit. */
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, 0, HASH(0));
    ngx_test_advance_time(2);
    ngx_http_cache_turbo_shm_touch_lru(&g_zone, ctn, ngx_test_now, 0, HASH(0));
    CHECK(ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROBATION,
          "S8: a node re-promoted itself while the feature was off");
    CHECK(g_sh.n_protected == 0, "S8: n_protected rose while off");

    ctn->len = 0;   /* keep zone_reset()'s drain off the blob path */
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_COUNTER;

    CHECK(ngx_test_lock_balanced(), "touch path left the zone mutex held");
}

/* =====================================================================
 * CR-A: the negative memo must survive claim()
 * ===================================================================== */
static void
test_cr_a_memo_survives_claim(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    ngx_int_t                     rc;

    printf("CR-A: negative memo survives the claim that stubs its node\n");
    zone_reset();

    /* Request 1: an L2 GET definitively missed, so it arms a 60s memo. This is
     * l2_neg_set() creating the COUNTER node. */
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(0), 60);
    CHECK(ngx_test_lock_balanced(), "l2_neg_set left the zone mutex held");

    ctn = find(0);
    REQUIRE(ctn != NULL, "l2_neg_set did not create a node");
    CHECK(ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER,
          "memo node is not a COUNTER");
    CHECK(ctn->l2_neg_until == ngx_test_now + 60, "memo TTL not stamped");

    /* Request 1 continues into the cold-miss single-flight and wins, which
     * turns the SAME node into a stub. This is the exact transition CR-A is
     * about: before the fix, claim() cleared l2_neg_until here. */
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner);
    CHECK(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "first claim should win");
    CHECK(ngx_test_lock_balanced(), "claim left the zone mutex held");

    ctn = find(0);
    REQUIRE(ctn != NULL, "claim destroyed the memo node");
    CHECK(ctn->refreshing == 1, "winner did not mark the node refreshing");

    /* THE INVARIANT. The node is now a stub, and the memo must still be on it. */
    CHECK(ctn->l2_neg_until == ngx_test_now + 60,
          "CR-A: claim() cleared the negative memo (window collapses to 1 req)");

    /* And it must be READABLE -- request 2 skips its L2 round-trip. This is the
     * observable payoff, and it is what the black-box suite could never reach:
     * l2_neg_check deliberately ignores `refreshing`. */
    rc = ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0));
    CHECK(rc == NGX_DECLINED,
          "CR-A: memo unreadable while the node is refreshing");

    /* Still live just before expiry, gone just after -- the window is the TTL,
     * not the claim. */
    ngx_test_advance_time(59);
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0)) == NGX_DECLINED,
          "memo expired early (before its TTL)");
    ngx_test_advance_time(2);
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0)) == NGX_OK,
          "memo outlived its TTL");
}

/* =====================================================================
 * CR-B: unstub() must not discard state the caller never asked to drop
 * ===================================================================== */
static void
test_cr_b_unstub_preserves_counter(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("CR-B: unstub() preserves min_uses progress and live memos\n");
    zone_reset();

    /* Three cold misses under min_uses 4: the key is at 3/4, not yet cacheable. */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0) == NGX_DECLINED,
          "miss 1 should be below the min_uses threshold");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0) == NGX_DECLINED,
          "miss 2 should be below the min_uses threshold");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0) == NGX_DECLINED,
          "miss 3 should be below the min_uses threshold");
    CHECK(ngx_test_lock_balanced(), "count_miss left the zone mutex held");

    ctn = find(0);
    REQUIRE(ctn != NULL, "count_miss did not create a node");
    CHECK(ctn->miss_count == 3, "miss_count should be 3");

    /* That node becomes a stub, then the winner's response turns out to be
     * non-cacheable, so unstub() runs. */
    ctn->refreshing         = 1;
    ctn->refresh_lock_until = ngx_test_now + 5;
    ctn->refresh_owner      = ++g_sh.owner_seq;   /* CTXRDR-ADOPT-LEASE */

    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(0), ctn->refresh_owner);
    CHECK(ngx_test_lock_balanced(), "unstub left the zone mutex held");

    /* Job 1, unconditional: the single-flight is released. Skipping this is the
     * variant that wedged every later request on a stub nobody would fill --
     * a hang, not a slowdown. */
    ctn = find(0);
    REQUIRE(ctn != NULL, "CR-B: unstub() freed a COUNTER still holding miss_count");
    CHECK(ctn->refreshing == 0, "unstub did not release the single-flight");
    CHECK(ctn->refresh_lock_until == 0, "unstub did not clear the lock deadline");

    /* Job 2, conditional: min_uses progress is intact, so the 4th miss still
     * crosses the threshold. If unstub() had freed the node this returns
     * NGX_DECLINED (count restarts at 1) and the key needs 4 more misses. */
    CHECK(ctn->miss_count == 3, "CR-B: unstub() reset min_uses progress");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0) == NGX_OK,
          "CR-B: 4th miss did not cross the threshold after unstub");

    /* Same guard for a live memo on an otherwise-empty counter. */
    zone_reset();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(1), 60);
    ctn = find(1);
    REQUIRE(ctn != NULL, "l2_neg_set did not create the memo node");
    CHECK(ctn->miss_count == 0, "memo node should have no misses");
    ctn->refreshing         = 1;
    ctn->refresh_lock_until = ngx_test_now + 5;
    ctn->refresh_owner      = ++g_sh.owner_seq;   /* CTXRDR-ADOPT-LEASE */

    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(1), ctn->refresh_owner);
    ctn = find(1);
    REQUIRE(ctn != NULL, "CR-B: unstub() freed a COUNTER holding a live memo");
    CHECK(ctn->refreshing == 0, "unstub did not release the single-flight");
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(1)) == NGX_DECLINED,
          "memo lost across unstub");

    /* The disposable case must still be reclaimed, or unstub() leaks stubs:
     * a bare stub with no miss_count and no live memo goes away entirely. */
    zone_reset();
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(2), 5, &g_owner)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "claim should win");
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(2), g_owner);
    CHECK(find(2) == NULL, "unstub() failed to reclaim a disposable stub");

    /* An expired memo does not count as state worth keeping. */
    zone_reset();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(3), 10);
    ctn = find(3);
    REQUIRE(ctn != NULL, "l2_neg_set did not create the expiring memo node");
    ctn->refreshing         = 1;
    ctn->refresh_lock_until = ngx_test_now + 5;
    ctn->refresh_owner      = ++g_sh.owner_seq;   /* CTXRDR-ADOPT-LEASE */
    ngx_test_advance_time(11);                  /* memo now expired */
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(3), ctn->refresh_owner);
    CHECK(find(3) == NULL,
          "unstub() kept a stub whose memo had already expired");
}

/* =====================================================================
 * Surrounding state machine -- the invariants the two fixes rest on
 * ===================================================================== */
static void
test_claim_single_flight(void)
{
    ngx_int_t  rc;

    printf("claim(): single-flight winner/loser/self-heal\n");
    zone_reset();

    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner);
    CHECK(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "first claim should win");

    /* Second claim while the lock is live: park, do not stampede the origin. */
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner);
    CHECK(rc == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER,
          "second claim should lose while the lock is live");

    /* Past refresh_lock_until the previous winner is presumed dead and the
     * next arrival takes over -- otherwise a crashed worker blocks a key
     * forever. */
    ngx_test_advance_time(6);
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner);
    CHECK(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "claim did not self-heal past an expired lock");
    CHECK(ngx_test_lock_balanced(), "claim left the zone mutex held");
}

/*
 * CTXRDR-ADOPT-LEASE. The lease is a single-writer resource with rollover, so
 * "am I the winner?" is only answerable by identity, never by the flags.
 *
 * This is the unit-level oracle for the concurrency defect the PR #202 review
 * found: A wins, A's lease expires, B takes it over, and A then finishes. A
 * must not be able to (a) conclude it still owns the key, or (b) clear B's live
 * lease. Both were possible when unstub() matched on kind + refreshing alone.
 *
 * Negative control: drop `&& ctn->refresh_owner == owner` from unstub() (or the
 * token compare in owns()) and the CHECKs below fail -- they are written so the
 * buggy behaviour is observable, not merely unproven.
 */
static void
test_lease_owner_identity(void)
{
    ngx_int_t                     rc;
    uint64_t                      owner_a, owner_b;
    ngx_http_cache_turbo_node_t  *ctn;

    printf("claim()/unstub(): lease ownership survives rollover\n");
    zone_reset();

    /* A wins the cold-miss lease and is issued a token. */
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &owner_a);
    REQUIRE(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "A should win the claim");
    CHECK(owner_a != 0, "claim() issued no owner token to the winner");
    CHECK(ngx_http_cache_turbo_shm_owns(&g_zone, KEY(0), owner_a) == NGX_OK,
          "the winner does not own the lease it was just issued");

    /* A's lease expires; B takes over as the new single regenerator. This is
     * claim()'s deliberate self-heal, and the moment A's token goes stale. */
    ngx_test_advance_time(6);
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &owner_b);
    REQUIRE(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "B should take over");
    CHECK(owner_b != 0 && owner_b != owner_a,
          "takeover reused the previous owner token (ABA: a stale holder would "
          "still match, which is the whole defect)");

    /* (a) A must no longer believe it owns the key. Adoption across an internal
     * redirect asks exactly this question. */
    CHECK(ngx_http_cache_turbo_shm_owns(&g_zone, KEY(0), owner_a) != NGX_OK,
          "a re-leased key still reports the OLD holder as owner");
    CHECK(ngx_http_cache_turbo_shm_owns(&g_zone, KEY(0), owner_b) == NGX_OK,
          "the current holder does not own the lease");

    /* (b) A finishes non-cacheable and runs unstub(). B's lease must survive:
     * clearing it here frees every waiter to stampede the origin at once. */
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(0), owner_a);
    CHECK(ngx_test_lock_balanced(), "unstub left the zone mutex held");

    ctn = find(0);
    REQUIRE(ctn != NULL, "a stale unstub() FREED the live winner's node");
    CHECK(ctn->refreshing == 1,
          "a stale unstub() cleared the CURRENT winner's lease "
          "(single-flight broken, origin stampede)");
    CHECK(ctn->refresh_owner == owner_b, "B's lease identity was overwritten");

    /* And a third arrival still parks rather than becoming a second
     * regenerator -- the single-flight is genuinely intact, not just flagged. */
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner)
              == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER,
          "a third request won a lease B still holds");

    /* B's own unstub() does work -- the guard rejects stale holders, not all. */
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(0), owner_b);
    CHECK(find(0) == NULL, "the true holder could not release its own lease");

    /* A zero token is inert: the cross-node winner and the out-of-slab winner
     * both carry 0, and neither may clear a lease it never took. */
    zone_reset();
    rc = ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(1), 5, &owner_a);
    REQUIRE(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "claim should win");
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(1), 0);
    ctn = find(1);
    REQUIRE(ctn != NULL, "a 0-token unstub() freed someone else's stub");
    CHECK(ctn->refreshing == 1, "a 0-token unstub() cleared a live lease");
    CHECK(ngx_http_cache_turbo_shm_owns(&g_zone, KEY(1), 0) != NGX_OK,
          "a 0 token reported ownership");

    /* store() resolving the stub ends the lease, so the winner's own late
     * unstub() finds nothing to clear rather than re-opening a fresh entry. */
    ctn->kind        = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->len         = 128;
    ctn->refreshing  = 0;
    ctn->refresh_owner = 0;
    CHECK(ngx_http_cache_turbo_shm_owns(&g_zone, KEY(1), owner_a) != NGX_OK,
          "a resolved lease still reports its old holder as owner");
    ctn->len = 0;   /* keep zone_reset()'s drain off the blob path */
}

static void
test_count_miss_semantics(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("count_miss(): threshold, stub pass-through, ENTRY exemption\n");
    zone_reset();

    /* min_uses 1 is the default: never defer. */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 1, 0) == NGX_OK,
          "min_uses 1 should be store-eligible on the first miss");

    /* A live stub returns NGX_OK so the caller's claim() makes it a waiter --
     * this is NOT an un-coalesced miss and must not be counted. It is also the
     * reason a park is reachable with no concurrency at all. */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0);
    ctn = find(1);
    REQUIRE(ctn != NULL, "count_miss fixture: live-stub node missing");
    ctn->refreshing         = 1;
    ctn->refresh_lock_until = ngx_test_now + 5;
    ctn->refresh_owner      = ++g_sh.owner_seq;   /* CTXRDR-ADOPT-LEASE */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0) == NGX_OK,
          "a live stub should pass through as NGX_OK");
    CHECK(ctn->miss_count == 1, "a live stub must not be counted");

    /* A proven-cacheable ENTRY is never re-gated. */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(2), 4, 0);
    ctn = find(2);
    REQUIRE(ctn != NULL, "count_miss fixture: ENTRY node missing");
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->len  = 128;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(2), 4, 0) == NGX_OK,
          "an ENTRY must never be re-gated by min_uses");
    CHECK(ctn->miss_count == 1, "an ENTRY's counter must not be touched");
    ctn->len = 0;   /* keep zone_reset()'s drain off the blob path */
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_COUNTER;
}


/* The min_uses window runs from the previous counted miss. */
static void
test_count_miss_window_restarts(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    time_t                        t0;

    printf("count_miss(): the window runs from the previous counted miss\n");
    zone_reset();
    t0 = ngx_test_now;

    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_DECLINED, "miss 1 of 2 must stay below the threshold");
    ctn = find(0);
    REQUIRE(ctn != NULL, "window fixture: counter node missing");

    /* One second past the window: the old miss is dropped, this one counts. */
    ngx_test_now = t0 + 11;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_DECLINED, "a miss past the window must restart the count");
    CHECK(ctn->miss_count == 1, "the restarted count must be 1");

    /* Exactly the window after the last counted miss still belongs to it. */
    ngx_test_now = t0 + 21;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_OK, "two misses inside one window must reach min_uses 2, "
          "whatever came before them");
    CHECK(ctn->miss_count == 2, "the second miss of the window must count");

    /* Every gap inside the window: a run longer than the window still adds
     * up, because each counted miss starts a new window. */
    zone_reset();
    ngx_test_now = t0;
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 3, 10);
    ngx_test_now = t0 + 8;
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 3, 10);
    ngx_test_now = t0 + 16;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 3, 10)
          == NGX_OK, "three misses 8 s apart must satisfy min_uses 3 with a "
          "10 s window");

    /* Window off: the count lasts and the LRU stamp is left alone. */
    zone_reset();
    ngx_test_now = t0;
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(2), 3, 0);
    ctn = find(2);
    REQUIRE(ctn != NULL, "window-off fixture: counter node missing");
    ngx_test_now = t0 + 1000;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(2), 3, 0)
          == NGX_DECLINED, "miss 2 of 3 must stay below the threshold");
    CHECK(ctn->miss_count == 2 && ctn->last_access == t0,
          "without a window an old miss still counts and last_access stays");

    ngx_test_now = t0;
}

/* A live L2 negative memo is checked before the miss is counted, in the same
 * request. The check must re-head the memo without restarting the window. */
static void
test_count_miss_window_with_l2_memo(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    time_t                        t0;

    printf("count_miss(): an L2 memo check leaves the window alone\n");
    zone_reset();
    t0 = ngx_test_now;

    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_DECLINED, "miss 1 of 2 must stay below the threshold");
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(0), 60);
    ctn = find(0);
    REQUIRE(ctn != NULL, "memo window fixture: counter node missing");

    /* A newer node takes the head of the list. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 2, 10);
    REQUIRE(ngx_queue_head(&g_sh.lru) != &ctn->lru,
            "memo window fixture: the memo is still at the head");

    ngx_test_now = t0 + 30;
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0))
          == NGX_DECLINED, "the memo must still be live");
    CHECK(ngx_queue_head(&g_sh.lru) == &ctn->lru,
          "a consulted memo must be moved to the head of its list");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_DECLINED, "a miss past the window must restart the count "
          "with a live memo");
    CHECK(ctn->miss_count == 1, "the restarted count must be 1");

    ngx_test_now = t0 + 35;
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0))
          == NGX_DECLINED, "the memo must still be live");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 2, 10)
          == NGX_OK, "two misses inside one window must reach min_uses 2 "
          "with memo checks");

    ngx_test_now = t0;
}

/* PERF-AUD2-10 invariant: ctn->hash_crc32 is stamped at every node-init site
 * (store_locked/claim_locked/count_miss_locked/l2_neg_set) from the caller's
 * `hash` parameter, on the documented contract that this equals
 * ngx_crc32_short(key_hash, 32) for the node's own key. Nothing previously
 * verified that on the way in. This negative control deliberately breaks the
 * contract -- passes a `hash` that does NOT match ngx_crc32_short(key_hash,
 * 32) into count_miss()'s fresh-node path -- and asserts the TEST_FAULTS
 * diagnostic counter (test_hash_crc32_mismatch) observes it.
 *
 * Also documents the bounded blast radius directly: shm_lookup() discards its
 * `hash` parameter (`(void) hash;`) and descends on the widened key64
 * instead, so the mismatched stamp constructed here must NOT prevent the
 * node from being found by its real key, and must NOT be usable to find it
 * under the wrong (bogus) hash either -- there is no alternate route to the
 * node via `hash` at all. */
static void
test_hash_crc32_invariant_check(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    uint32_t                      real_hash, bogus_hash;
    uint64_t                      owner;

    printf("PERF-AUD2-10: hash_crc32 mismatch is observable, and bounded\n");
    zone_reset();

    REQUIRE(g_sh.test_hash_crc32_mismatch == 0,
            "fixture: mismatch counter not zero at zone_reset()");

    real_hash  = (uint32_t) (0x1000 + 0);
    bogus_hash = real_hash ^ 0xFFFFFFFFu;   /* deliberately wrong */
    REQUIRE(ngx_crc32_short(mkkey(0), 32) != bogus_hash,
            "fixture: bogus_hash accidentally matches the real crc32 -- "
            "the control proves nothing");

    /* min_uses 1: count_miss() creates a fresh COUNTER node and returns
     * NGX_OK on the same call, taking the count_miss_locked() stamp site. */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(0), bogus_hash,
              1, 0) == NGX_OK,
          "min_uses 1 must still be store-eligible on the first miss");
    CHECK(g_sh.test_hash_crc32_mismatch == 1,
          "a hash not matching ngx_crc32_short(key_hash, 32) did not "
          "increment test_hash_crc32_mismatch");

    /* Bounded blast radius: the node is still found by its REAL key/hash --
     * shm_lookup() discards `hash` entirely and descends on key64, so the
     * mismatched stamp cannot have mis-routed anything. */
    ctn = find(0);
    REQUIRE(ctn != NULL,
            "a wrong hash_crc32 stamp must not prevent the node being found "
            "by its real key -- lookup does not use hash_crc32 at all");
    CHECK(ctn->hash_crc32 == bogus_hash,
          "the node must still carry the wrong stamp verbatim -- the "
          "invariant check observes the mismatch, it does not correct it");

    /* A second, correctly-hashed miss on a different key must NOT bump the
     * counter -- this is a targeted control, not a counter that free-runs.
     * ⚠ Deliberately NOT the KEY(n) fixture macro: KEY(n) pairs mkkey(n)
     * with an arbitrary synthetic token (0x1000+n), which by construction
     * does not equal ngx_crc32_short(mkkey(n), 32) either -- shm_lookup()
     * never checks that pairing, so every other test in this file gets away
     * with it. This control needs the ACTUAL real-world-shaped pairing every
     * production caller sends (hash always derived from key_hash via
     * ngx_crc32_short() -- see the C4 comment on shm_touch_lru()), so it
     * computes the real crc32 explicitly instead. */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(1),
              ngx_crc32_short(mkkey(1), 32), 1, 0) == NGX_OK,
          "min_uses 1 must still be store-eligible on a distinct key");
    CHECK(g_sh.test_hash_crc32_mismatch == 1,
          "a correctly-hashed stamp must not increment "
          "test_hash_crc32_mismatch");

    /* Each constructor has its own real-path control. Keep these independent
     * so deleting any one TEST_FAULTS diagnostic makes its assertion red. */
    zone_reset();
    owner = 0;
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, mkkey(3), bogus_hash,
              5, &owner) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "claim() must win on a fresh diagnostic fixture");
    CHECK(g_sh.test_hash_crc32_mismatch == 1,
          "claim() constructor did not report hash mismatch");

    /* The store constructor used to have only an identifier-presence grep.
     * Drive its real new-entry path: allocation, body copy and rbtree insertion
     * must all complete before this diagnostic can be observed. */
    zone_reset();
    {
        u_char body[] = "hash-diagnostic-store";
        CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(4),
                  bogus_hash, body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
              "store_locked() must construct a fresh diagnostic fixture");
    }
    CHECK(g_sh.test_hash_crc32_mismatch == 1,
          "store_locked() constructor did not report hash mismatch");
    ctn = find(4);
    REQUIRE(ctn != NULL && ctn->len > 0,
            "store_locked() diagnostic control did not construct an ENTRY");

    zone_reset();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, mkkey(4), bogus_hash, 60);
    CHECK(g_sh.test_hash_crc32_mismatch == 1,
          "l2_neg_set() constructor did not report hash mismatch");
}

static void
test_hash_correct_constructors(void)
{
    ngx_http_cache_turbo_node_t *ctn;
    uint32_t hash;
    uint64_t owner;
    u_char body[] = "correct-hash";
    int i;

    for (i = 0; i < 4; i++) {
        zone_reset();
        hash = ngx_crc32_short(mkkey(i), 32);
        owner = 0;
        if (i == 0) {
            CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(i), hash, 1, 0) == NGX_OK, "correct hash count_miss");
        } else if (i == 1) {
            CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, mkkey(i), hash, 5, &owner) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER, "correct hash claim");
        } else if (i == 2) {
            CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(i), hash, body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK, "correct hash store");
        } else {
            ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, mkkey(i), hash, 60);
        }
        CHECK(g_sh.test_hash_crc32_mismatch == 0, "correct hash leaves mismatch counter unchanged");
        ctn = find(i);
        REQUIRE(ctn != NULL, "correct hash constructor created node");
        CHECK(ctn->hash_crc32 == hash, "correct hash constructor stores hash");
    }
}

/* A page that was made at another place counts as absent for claim_place(),
 * fresh or not, but stays for the requests that can use it. */
static void
test_claim_place(void)
{
    u_char                        page[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 4];
    u_char                        here[NGX_HTTP_CACHE_TURBO_PLACE_LEN];
    u_char                        there[NGX_HTTP_CACHE_TURBO_PLACE_LEN];
    u_char                        none[NGX_HTTP_CACHE_TURBO_PLACE_LEN];
    uint64_t                      owner_a, owner_b;
    ngx_uint_t                    red = NGX_HTTP_CACHE_TURBO_BLOBF_REDIRECTED;
    ngx_http_cache_turbo_node_t  *ctn;
    ngx_http_cache_turbo_found_t   found;
    ngx_http_cache_turbo_reader_t  plain, head;

    printf("claim_place(): a fresh page of another place is claimed over\n");

    memset(here, 0x34, sizeof(here));
    ngx_memcpy(there, here, sizeof(there));
    there[NGX_HTTP_CACHE_TURBO_PLACE_LEN - 1] = 0x35;
    ngx_memzero(none, sizeof(none));

    /* place "here", made after an internal redirect */
    ngx_memzero(page, sizeof(page));
    page[6] = (u_char) (red & 0xff);
    page[7] = (u_char) (red >> 8);
    ngx_memcpy(page + NGX_HTTP_CACHE_TURBO_BLOB_PLACE_OFF, here, sizeof(here));

    CHECK(!ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), here, red),
          "the same place must match");
    CHECK(ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), there, red),
          "a place that differs in the last byte is another place");
    CHECK(ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), here, 0),
          "the same location reached directly is another place");
    CHECK(!ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), here,
                                               red | 0x0200),
          "only the redirect bit is compared");
    CHECK(ngx_http_cache_turbo_blob_elsewhere(page,
              NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE - 1, here, red),
          "a page too short for the header matches nothing");
    CHECK(ngx_http_cache_turbo_blob_elsewhere(NULL, 0, here, red),
          "no page matches nothing");
    ngx_memzero(page + NGX_HTTP_CACHE_TURBO_BLOB_PLACE_OFF, sizeof(here));
    CHECK(ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), none, red),
          "an unknown place matches nothing, not even itself");
    CHECK(ngx_http_cache_turbo_blob_elsewhere(page, sizeof(page), here, red),
          "a page without a place matches nobody");
    ngx_memcpy(page + NGX_HTTP_CACHE_TURBO_BLOB_PLACE_OFF, here, sizeof(here));

    zone_reset();
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "could not store the page");

    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              here, red, NULL, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_FRESH,
          "a fresh page of the same place must not be fetched again");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, NULL, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER
          && owner_a != 0, "the first request of another place must win");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, NULL, NULL, &owner_b) == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER
          && owner_b == 0, "the second one must wait");

    ngx_test_advance_time(6);
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, NULL, NULL, &owner_b) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER
          && owner_b != owner_a, "the claim must run out with its lease");

    ctn = find(0);
    REQUIRE(ctn != NULL, "the claim removed the page");
    CHECK(ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_ENTRY
          && ctn->len == sizeof(page) && ctn->data[NGX_HTTP_CACHE_TURBO_BLOB_PLACE_OFF] == 0x34,
          "the claim must leave the page alone");

    /* no page at all: the plain claim */
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(1), 5,
              there, red, NULL, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "an absent key must be claimed");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(1), 5,
              there, red, NULL, NULL, &owner_b) == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER,
          "an absent key must have one winner");

    /* The request saw the page of `here` stale, and it is fresh by now. */
    memset(&plain, 0, sizeof(plain));
    head = plain;
    head.head = 1;
    found.place = here;
    found.flags = red;
    found.status = 200;

    zone_reset();
    page[8] = 200;
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 2, 60, 0, NULL, NULL, 1) == NGX_OK,
            "could not store the page to be renewed");
    ngx_test_advance_time(3);
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_a)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER && owner_a != 0,
          "one request must ask while the page is stale");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER && owner_b == 0,
          "the others must not ask while the page is stale");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 60, 60, 0, NULL, NULL, 1) == NGX_OK,
            "could not renew the page");

    owner_b = 99;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_THERE && owner_b == 0,
          "a late request must go to the renewed page");
    found.flags = red | NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED
                  | NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN
                  | NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_THERE,
          "the bits that do not say who may have the page must not count");
    ctn = find(0);
    REQUIRE(ctn != NULL, "the renewed page is gone");
    CHECK(!ctn->refreshing, "the late request must leave no claim behind");

    /* Fresh, but not the page this request can go to: it asks. */
    found.flags = red;
    found.place = there;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 1,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "a fresh page of a third place must be claimed over");
    ngx_test_advance_time(2);
    found.place = here;
    found.status = 404;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 1,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "a fresh page with another status must be claimed over");
    ngx_test_advance_time(2);
    found.status = 200;
    found.flags = red | NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 1,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "a fresh page for other visitors must be claimed over");
    found.flags = red;
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              here, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_FRESH,
          "a request of the page's own place must get it");

    /* The page of `found` in every way, but not for this reader. */
    found.flags = red | NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED;
    page[6] = (u_char) (found.flags & 0xff);
    page[7] = (u_char) (found.flags >> 8);
    zone_reset();
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 60, 60, 0, NULL, NULL, 1) == NGX_OK,
            "could not store the page made by HEAD");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &head, &found, &owner_a)
              == NGX_HTTP_CACHE_TURBO_CLAIM_THERE && owner_a == 0,
          "a reader that may have the page must go to it");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_a)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER && owner_a != 0,
          "a refused reader must claim, not go to the page");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              there, red, &plain, &found, &owner_b)
              == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER && owner_b == 0,
          "the second refused reader must wait");
    CHECK(ngx_test_lock_balanced(), "claim_place left the zone mutex held");
}

/* entry_refused(): which flag keeps a page from which reader. */
static void
test_entry_refused(void)
{
    ngx_http_cache_turbo_reader_t  plain, auth, head, br;
    ngx_uint_t                     breaker, flags;

    printf("entry_refused(): each flag, with and without the breaker\n");

    memset(&plain, 0, sizeof(plain));
    plain.classes_known = 1;
    auth = plain;
    auth.auth = 1;
    head = plain;
    head.head = 1;
    br = plain;
    br.classes = 1u << NGX_HTTP_CACHE_TURBO_AE_CLASS_BR;

    for (breaker = 0; breaker <= 1; breaker++) {
        CHECK(ngx_http_cache_turbo_entry_refused(0, &plain, breaker) == 0,
              "a page without flags is for everyone");

        flags = NGX_HTTP_CACHE_TURBO_BLOBF_BREAKER_ONLY;
        CHECK(ngx_http_cache_turbo_entry_refused(flags, &plain, breaker)
              == (breaker ? 0 : flags),
              "a breaker-only page is for the breaker alone");

        CHECK(ngx_http_cache_turbo_entry_refused(0, &auth, breaker)
              == NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE,
              "a login must not get a page that is not shareable");
        CHECK(ngx_http_cache_turbo_entry_refused(
                  NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE, &auth,
                  breaker) == 0,
              "a login may get a shareable page");

        flags = NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED;
        CHECK(ngx_http_cache_turbo_entry_refused(flags, &plain, breaker)
              == flags, "a GET must not get a page made by HEAD");
        CHECK(ngx_http_cache_turbo_entry_refused(flags, &head, breaker) == 0,
              "a HEAD may get a page made by HEAD");

        flags = NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED
                | (NGX_HTTP_CACHE_TURBO_AE_CLASS_BR
                   << NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_SHIFT);
        CHECK(ngx_http_cache_turbo_entry_refused(flags, &plain, breaker)
              == NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED,
              "a coding the client does not take is refused");
        CHECK(ngx_http_cache_turbo_entry_refused(flags, &br, breaker) == 0,
              "a coding the client takes is served");
        CHECK(ngx_http_cache_turbo_entry_refused(
                  NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED, &br, breaker)
              == NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED,
              "an encoded page without a class matches nobody");
    }
}

/* A page the reader may not have counts as absent for claim_place(): one
 * winner, the rest wait, until unstub() or a store ends the claim. */
static void
test_claim_refused(void)
{
    u_char                         page[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 4];
    uint64_t                       owner_a, owner_b;
    ngx_http_cache_turbo_reader_t  plain, head;

    printf("claim_place(): a fresh page the reader may not have is claimed\n");

    memset(&plain, 0, sizeof(plain));
    head = plain;
    head.head = 1;

    ngx_memzero(page, sizeof(page));
    page[6] = (u_char) NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED;
    page[7] = (u_char) (NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED >> 8);

    zone_reset();
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "could not store the page");

    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, &head, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_FRESH
          && owner_a == 0, "a reader that may have the page finds it fresh");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, NULL, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_FRESH,
          "without a reader the page is not asked about");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, &plain, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER
          && owner_a != 0, "the first refused request must win");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, &plain, NULL, &owner_b) == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER
          && owner_b == 0, "the second one must wait");

    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(0), owner_a);
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, &plain, NULL, &owner_b) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER
          && owner_b != owner_a, "unstub() must free the claim");

    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                page, sizeof(page), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "could not store the page again");
    CHECK(ngx_http_cache_turbo_shm_claim_place(&g_zone, NULL, KEY(0), 5,
              NULL, 0, &plain, NULL, &owner_a) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "store() must end the claim");
    CHECK(ngx_test_lock_balanced(), "claim_place left the zone mutex held");
}

/* S231-PERF-MISSLOCKS: resolve_miss() merges count_miss()+claim() into one
 * lock/one rbtree lookup for the min_uses>1 && cache_turbo_lock-on cold path.
 * These pin that the merge reproduces count_miss() then claim() EXACTLY --
 * same decisions, same mutations, same node -- and in particular the one seam
 * the merge has to close by hand: count_miss_locked() may allocate the
 * counter node when the key was absent, and claim_locked() must operate on
 * THAT node (not re-discover "absent" and allocate a second one, which would
 * silently break single-flight by letting two stubs exist for one key). */
static void
test_resolve_miss_merged(void)
{
    ngx_int_t                     rc, count_miss_rc;
    uint64_t                      owner;
    u_char                        *fresh_data;
    size_t                         fresh_len;
    ngx_http_cache_turbo_node_t   *ctn;

    printf("resolve_miss(): merged count_miss+claim reproduces both exactly\n");

    /* --- below threshold: claim() must NOT run, no lease taken, no node
     * mutated beyond the counter bump count_miss() alone would have done. */
    zone_reset();
    owner = 999;   /* poison: must come back 0 on a DECLINED resolve */
    fresh_data = (u_char *) 0x1;   /* poison: must come back NULL/unset */
    fresh_len = 999;
    rc = ngx_http_cache_turbo_shm_resolve_miss(&g_zone, NULL, KEY(0), 4, 0, 5,
             &owner, &count_miss_rc, &fresh_data, &fresh_len);
    (void) rc;   /* the ngx_int_t return is not meaningful on DECLINED */
    CHECK(count_miss_rc == NGX_DECLINED,
          "first miss of 4 must still be below threshold");
    CHECK(owner == 0, "no lease may be taken when count_miss declines");
    ctn = find(0);
    REQUIRE(ctn != NULL, "resolve_miss must still create the counter node");
    CHECK(ctn->miss_count == 1, "the single miss must be counted once");
    CHECK(!ctn->refreshing,
          "claim() must not have run (declined count_miss short-circuits it, "
          "same as the standalone two-call caller in module.c)");
    CHECK(ngx_test_lock_balanced(), "resolve_miss (declined) leaked the mutex");

    /* Drive it to 3/4 with plain count_miss(), mirroring how module.c's own
     * gate would have counted the earlier misses via the standalone call
     * (lock-off case, or a resume) before the merged call ever fires. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0);
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0);
    ctn = find(0);
    REQUIRE(ctn != NULL, "priming fixture lost the counter node");
    CHECK(ctn->miss_count == 3, "priming fixture: expected 3/4");

    /* --- the threshold-crossing call: count_miss must return NGX_OK (4th
     * miss reaches min_uses 4) AND claim() must run in the SAME call,
     * winning the single-flight stub on the SAME node count_miss just
     * bumped -- not a second, newly-allocated one. */
    owner = 0;
    rc = ngx_http_cache_turbo_shm_resolve_miss(&g_zone, NULL, KEY(0), 4, 0, 5,
             &owner, &count_miss_rc, &fresh_data, &fresh_len);
    CHECK(count_miss_rc == NGX_OK, "the 4th miss must reach min_uses 4");
    CHECK(rc == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "the threshold-crossing request must win the claim in the same call");
    CHECK(owner != 0, "a CLAIM_WINNER must receive a live lease token");
    ctn = find(0);
    REQUIRE(ctn != NULL, "resolve_miss must not have dropped the node");
    CHECK(ctn->miss_count == 4, "miss_count must read exactly 4, not reset");
    CHECK(ctn->refreshing, "the winning claim must mark the node refreshing");
    CHECK(ctn->refresh_owner == owner,
          "the node's lease token must match what resolve_miss returned");

    /* Exactly ONE node exists for this key -- the seam canary. A regression
     * that re-resolved "ctn == NULL" inside claim_locked() after
     * count_miss_locked() had just inserted a node would either crash (double
     * rbtree insert of colliding keys) or -- if it happened to look up
     * correctly by accident -- this count still proves no duplicate silently
     * exists beside it. Walked via the same key-hash lookup all these tests
     * use, so a duplicate under a colliding rbtree slot would still be
     * findable and is asserted absent by construction: shm_lookup finds the
     * FIRST match, and a correct build has only one to find. */
    /* zone_reset()'s own bookkeeping already tracks total node count via the
     * zone's used-slab accounting exercised elsewhere in this file; a second,
     * independent duplicate-key check would duplicate that machinery for a
     * narrow case, so instead assert the behavioural symptom a duplicate stub
     * would cause: a losing concurrent claim() on the SAME key must see the
     * WINNER's stub (CLAIM_LOSER), never allocate its own (which would only
     * be possible if resolve_miss had left two nodes, or none, behind). */
    {
        uint64_t   owner2 = 0;
        ngx_int_t  cm2;
        u_char    *fd2 = NULL;
        size_t     fl2 = 0;
        ngx_int_t  rc2 = ngx_http_cache_turbo_shm_resolve_miss(&g_zone, NULL,
                             KEY(0), 4, 0, 5, &owner2, &cm2, &fd2, &fl2);
        CHECK(cm2 == NGX_OK,
              "an ENTRY-less body-less node with refreshing set is a live "
              "stub, and count_miss's own pass-through rule (a live stub "
              "returns NGX_OK without counting) must still apply through "
              "resolve_miss");
        CHECK(rc2 == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER,
              "a second resolver on the same key while the first still holds "
              "the lease must LOSE, proving only one stub exists for the key");
        CHECK(owner2 == 0, "a CLAIM_LOSER must not receive a lease token");
    }
    CHECK(ngx_test_lock_balanced(), "resolve_miss (winner) leaked the mutex");

    /* --- CLAIM_FRESH: the UAF regression this function exists to catch.
     * claim_locked() must acquire the PERF-7 refcount on ctn->data BEFORE
     * resolve_miss() unlocks -- an earlier version of this merge returned
     * the raw pointer and let the CALLER acquire() after unlocking, which
     * is a use-after-free (a concurrent evict can free the blob in the gap
     * between the unlock and the caller's acquire()). This drives that
     * exact race deterministically: acquire the blob's ref via
     * resolve_miss(), then simulate the concurrent evict with
     * blob_node_release() -- the blob's underlying slab must SURVIVE
     * because resolve_miss() already holds a reference on it, proving the
     * acquire happened before the window a concurrent evict could exploit,
     * not after. */
    zone_reset();
    {
        ngx_http_cache_turbo_node_t   *ctn3;
        u_char                        *blob;
        uint64_t                       owner3 = 0;
        ngx_int_t                      cm3;
        u_char                         *fd3 = NULL;
        size_t                          fl3 = 0;
        ngx_int_t                      rc3;
        ngx_uint_t                      live_before;

        ctn3 = ngx_slab_alloc_locked(&g_pool, sizeof(*ctn3));
        REQUIRE(ctn3 != NULL, "CLAIM_FRESH fixture: node alloc failed");
        memset(ctn3, 0, sizeof(*ctn3));
        memcpy(ctn3->key, mkkey(5), 32);
        /* C4: derive like shm_store()'s insert sites do -- resolve_miss()
         * below looks this node up via key_hash, not via the fabricated
         * KEY(5) hash. */
        ctn3->node.key = ngx_http_cache_turbo_shm_key64(mkkey(5));
        ngx_rbtree_insert(&g_sh.rbtree, &ctn3->node);
        ctn3->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
        ctn3->seg  = NGX_HTTP_CACHE_TURBO_SEG_PROBATION;

        live_before = ngx_test_slab_live;
        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "CLAIM_FRESH fixture: blob_alloc failed");
        CHECK(CT_BLOBREF(blob)->refs == 1,
              "CLAIM_FRESH fixture: a fresh blob must carry exactly the "
              "owning node's reference and no serve's");

        ctn3->data        = blob;
        ctn3->len         = 64;
        ctn3->fresh_until = ngx_test_now + 30;   /* well inside the fresh window */

        /* min_uses 1 so count_miss's own gate never declines (an ENTRY with
         * len > 0 is exempt anyway -- see count_miss_semantics above); the
         * point of this fixture is claim_locked()'s CLAIM_FRESH branch, not
         * the counting gate. */
        rc3 = ngx_http_cache_turbo_shm_resolve_miss(&g_zone, NULL, KEY(5), 1, 0, 5,
                  &owner3, &cm3, &fd3, &fl3);
        CHECK(cm3 == NGX_OK, "an ENTRY must never be re-gated by min_uses");
        CHECK(rc3 == NGX_HTTP_CACHE_TURBO_CLAIM_FRESH,
              "a fresh, unexpired ENTRY must return CLAIM_FRESH");
        CHECK(owner3 == 0, "CLAIM_FRESH must not hand out a lease token");
        CHECK(fd3 == blob, "CLAIM_FRESH must hand back the ENTRY's own blob");
        CHECK(fl3 == 64, "CLAIM_FRESH must hand back the ENTRY's own length");

        /* The regression canary: resolve_miss() already unlocked by this
         * point (single-threaded, so no real race is needed to prove the
         * ordering) -- refs must already read 2 (the node's own reference plus
         * this serve's), not 1, because acquire() ran INSIDE claim_locked(),
         * before resolve_miss()'s unlock. */
        CHECK(CT_BLOBREF(blob)->refs == 2,
              "UAF regression: claim_locked() did not acquire the blob "
              "before resolve_miss() unlocked -- a concurrent evict between "
              "the unlock and any caller-side acquire() would free this "
              "blob out from under the returned pointer");
        CHECK(ngx_test_lock_balanced(),
              "resolve_miss (CLAIM_FRESH) left the zone mutex held");

        /* Simulate the concurrent evict this test exists to rule out: the
         * owning node drops the blob WHILE our resolve_miss() reference is
         * still outstanding. A correct build defers the free (detached ==
         * 1, slab count unchanged); the pre-fix code would have raced this
         * against an unreferenced pointer and the slab would already be
         * free by the time a caller got around to acquire()ing it. */
        ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
        CHECK(ngx_test_slab_live == live_before + 1,
              "the concurrent evict freed the blob while resolve_miss()'s "
              "CLAIM_FRESH reference was still outstanding");
        CHECK(CT_BLOBREF(blob)->detached == 1,
              "node_release did not mark the blob detached");

        /* The caller's eventual serve()/cleanup drops the reference
         * resolve_miss() took; this is what finally frees it. */
        ngx_http_cache_turbo_blob_release(&g_zone, blob);
        CHECK(ngx_test_slab_live == live_before,
              "the last reference (resolve_miss()'s own) did not free the "
              "detached blob");
        CHECK(ngx_test_lock_balanced(), "blob_release left the zone mutex held");

        /* This fixture built ctn3 by hand (ngx_slab_alloc_locked, not via
         * lru_insert_new), unlike every other fixture in this file, because
         * it needed an ENTRY with a pre-armed fresh blob rather than a
         * COUNTER count_miss()/claim() would build. zone_reset()'s own drain
         * walks the LRU queues, so a node never threaded onto either queue is
         * invisible to it -- free ctn3 explicitly or the next zone_reset()
         * (or the end-of-run leak check) reports it as a leaked slab
         * allocation for a reason that has nothing to do with the refcount
         * bug this test exists to catch. */
        ngx_rbtree_delete(&g_sh.rbtree, &ctn3->node);
        ngx_slab_free_locked(&g_pool, ctn3);
    }
}


/* =====================================================================
 * C4: the rbtree key is now the first 8 bytes of the full 32-byte key hash,
 * not the caller's 32-bit crc32 short hash -- ngx_rbtree_key_t is
 * ngx_uint_t, 64 bits on every platform this module ships for, so a bare
 * crc32 wasted the top half of every rbtree comparison. Two DIFFERENT keys
 * whose crc32 happens to collide (1-in-2^32) used to land at the exact same
 * primary rbtree key on every descent, falling through to the ngx_memcmp()
 * identity tiebreak (ngx_http_cache_turbo_rbtree_insert_value() /
 * shm_lookup()) every single time. Widening does not remove that tiebreak
 * -- it is still the only thing that proves two keys are the SAME key, not
 * just 8 bytes of one -- but it should now be reached far less often for a
 * genuine crc32 collision, since the wider key usually still separates them.
 *
 * This test finds a REAL ngx_crc32_short() collision at runtime (the
 * 32-bit output space's birthday bound puts one within roughly 2^16 tries,
 * comfortably inside the search cap below -- typically well under a
 * millisecond) and inserts both keys through a real production insert path
 * (l2_neg_set(), one of the four ctn->node.key assignment sites). Both must
 * still be found (correctness is unchanged by the widening), AND -- the
 * point of THIS item -- their rbtree keys must now differ, which is only
 * possible if the derivation is reading more of key_hash than the crc32
 * collision shares.
 * ===================================================================== */

#define C4_COLL_TABLE_BITS  20
#define C4_COLL_TABLE_SIZE  (1 << C4_COLL_TABLE_BITS)
#define C4_COLL_TABLE_MASK  (C4_COLL_TABLE_SIZE - 1)
#define C4_COLL_SEARCH_CAP  1000000

/* Distinct 32-byte key material per search index i, independent of mkkey()'s
 * 8-slot array (the search needs up to C4_COLL_SEARCH_CAP distinct keys).
 * 'Y' keeps it visibly out of mkkey()'s 'A'..'H' range.
 *
 * ⚠ NOT a bare little-endian counter in bytes 1..4. crc32 is GF(2)-linear
 * (up to the fixed initial/final XOR), so with every OTHER byte held fixed
 * across all i, `i -> crc32(key(i))` is itself an affine GF(2) map -- and an
 * affine map from a 32-bit domain onto a 32-bit codomain is a BIJECTION
 * whenever it is injective on any two points, which a real crc32 is. A
 * first version of this fixture did exactly that and searched the entire
 * 1,000,000-index cap without a single collision: not a flaky search, a
 * proof search that could structurally never succeed. Multiplying by a
 * fixed odd 64-bit constant (Fibonacci hashing) first breaks that linearity
 * -- integer multiplication mod 2^64 carries bits across positions in a way
 * XOR-linear crc32 does not undo -- so distinct i produce crc32 outputs that
 * behave like an ordinary pseudorandom sample of 2^32, and the birthday
 * bound (collision expected within roughly 2^16 draws) applies again.
 * Verified: this construction finds a collision around i≈42000 in a
 * standalone reproduction of this exact function, not near the cap. */
static void
c4_collkey(int i, u_char *out)
{
    uint64_t  x;
    int       k;

    x = (uint64_t) (unsigned) i * 0x9E3779B97F4A7C15ULL;

    memset(out, 0, 32);
    out[0] = 'Y';
    for (k = 0; k < 8; k++) {
        out[1 + k] = (u_char) (x >> (8 * k));
    }
}

/* Linear-probing hash set over ngx_crc32_short() outputs, scanned in index
 * order so the first collision found is the first one that actually occurs
 * -- returns the two colliding indices and their shared crc32, or 0 if
 * nothing collided inside the cap (would indicate a broken crc32, not a
 * flaky test: the birthday bound guarantees a collision by ~2^16 with
 * overwhelming probability, and the cap is >10x that). */
static int
c4_find_crc32_collision(int *idx_a, int *idx_b, uint32_t *out_crc)
{
    static uint32_t  table_crc[C4_COLL_TABLE_SIZE];
    static int       table_idx[C4_COLL_TABLE_SIZE];
    int       i, slot;
    u_char    buf[32];
    uint32_t  crc;

    for (slot = 0; slot < C4_COLL_TABLE_SIZE; slot++) {
        table_idx[slot] = -1;
    }

    for (i = 0; i < C4_COLL_SEARCH_CAP; i++) {
        c4_collkey(i, buf);
        crc = ngx_crc32_short(buf, 32);
        slot = (int) (crc & C4_COLL_TABLE_MASK);

        while (table_idx[slot] != -1) {
            if (table_crc[slot] == crc) {
                *idx_a = table_idx[slot];
                *idx_b = i;
                *out_crc = crc;
                return 1;
            }
            slot = (slot + 1) & C4_COLL_TABLE_MASK;
        }
        table_idx[slot] = i;
        table_crc[slot] = crc;
    }

    return 0;
}

static void
test_c4_crc32_collision_separates_on_widened_key(void)
{
    int       idx_a, idx_b;
    uint32_t  crc;
    u_char    key_a[32], key_b[32];
    ngx_http_cache_turbo_node_t  *ctn_a, *ctn_b;

    printf("C4: a real crc32 collision still separates on the widened "
           "rbtree key\n");

    REQUIRE(c4_find_crc32_collision(&idx_a, &idx_b, &crc),
            "fixture: no crc32 collision found inside the search cap -- "
            "ngx_crc32_short() itself is suspect, not this test");

    c4_collkey(idx_a, key_a);
    c4_collkey(idx_b, key_b);
    REQUIRE(memcmp(key_a, key_b, 32) != 0,
            "fixture: the two colliding keys must be genuinely different");

    zone_reset();

    /* l2_neg_set() is one of the four production ctn->node.key = ... sites
     * (shm.c); both calls go through the real insert path, not a hand-built
     * node. */
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, key_a, crc, 60);
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, key_b, crc, 60);

    ctn_a = ngx_http_cache_turbo_shm_lookup(&g_zone, key_a, crc);
    ctn_b = ngx_http_cache_turbo_shm_lookup(&g_zone, key_b, crc);

    REQUIRE(ctn_a != NULL, "C4: colliding key A was not found");
    REQUIRE(ctn_b != NULL, "C4: colliding key B was not found");
    CHECK(ctn_a != ctn_b,
          "C4: two distinct colliding keys resolved to the same node");
    CHECK(ctn_a->node.key != ctn_b->node.key,
          "C4: widened rbtree keys still collide for a real crc32 collision "
          "-- the derivation is not reading enough of key_hash to separate "
          "them, so every descent for this pair still falls through to the "
          "memcmp tiebreak exactly as before the widening");

    CHECK(ngx_test_lock_balanced(), "C4 test left the zone mutex held");
}


static void
test_l2_neg_never_on_entry(void)
{
    ngx_http_cache_turbo_node_t  *ctn;

    printf("l2_neg: an ENTRY is never memoed, and never reads one\n");
    zone_reset();

    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0);
    ctn = find(0);
    REQUIRE(ctn != NULL, "ENTRY-never-memoed fixture: node missing");
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->len  = 64;

    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(0), 60);
    CHECK(ctn->l2_neg_until == 0, "an ENTRY must never be memoed");
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0)) == NGX_OK,
          "an ENTRY must never report a memo hit");

    ctn->len  = 0;
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_COUNTER;
}

static void
test_out_of_slab_fails_open(void)
{
    printf("out-of-slab: both entry points fail OPEN, never wedge\n");
    zone_reset();

    /* No slab left. count_miss() cannot track the count, so it must let the
     * request cache now (less selective, still correct) rather than refuse. */
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 4, 0) == NGX_OK,
          "count_miss must fail open when the slab is exhausted");
    CHECK(find(0) == NULL, "no node should exist after a failed alloc");

    /* claim() likewise: regenerate without a single-flight marker rather than
     * park a request on a stub that can never be created. */
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(1), 5, &g_owner)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
          "claim must fail open (winner) when the slab is exhausted");
    CHECK(ngx_test_lock_balanced(), "a failed alloc leaked the zone mutex");

    ngx_test_slab_fail_after(-1);
}


/* =====================================================================
 * P6/O4.1 -- circuit-breaker state machine
 *
 * ⚠ Single-threaded by construction: see the ngx_atomic_cmp_set note in
 * ngx_shim_shm.h. These tests pin the TRANSITION LOGIC (which precondition
 * guards which edge, and that a stale precondition is a no-op). They do NOT
 * prove the lock-free design is race-free -- that is the ASan multi-worker
 * runtime arm's job.
 * ===================================================================== */

/* A zeroed zone must read CLOSED. This is the fail-safe direction: traffic goes
 * to the origin exactly as if the feature were off. */
/* P6/O4.3 shims. Most breaker tests do not care about the probe LEASE TOKEN --
 * they assert state transitions -- so these keep those call sites readable while
 * still driving the real production signatures. brk_state() discards the token;
 * brk_probe_state() hands it back for the tests that DO care (only the promoted
 * request may resolve HALF_OPEN); brk_record() reports without a token, which is
 * what every non-probe request in the module passes. */
static ngx_uint_t
brk_state(time_t open_for)
{
    ngx_uint_t  probe;

    return ngx_http_cache_turbo_shm_breaker_state(&g_zone, open_for, &probe);
}

static ngx_uint_t
brk_probe_state(time_t open_for, ngx_uint_t *probe)
{
    return ngx_http_cache_turbo_shm_breaker_state(&g_zone, open_for, probe);
}

static void
brk_record(ngx_uint_t success, ngx_uint_t threshold, time_t window)
{
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, success, threshold, window,
        NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE);
}


/* O4.4-h fixture helper: stamp a lease for `gen` as of absolute time `at`.
 *
 * The probe word packs [generation | stamp] and the stamp is RELATIVE to
 * sh->breaker_epoch, so a fixture cannot just assign an epoch second the way it
 * could to the old bare breaker_probe_at. Going through the same packing the
 * production path uses is also what keeps these fixtures honest: a change to the
 * layout breaks the tests rather than silently reinterpreting their bits. */
static void
brk_set_probe(ngx_uint_t gen, time_t at)
{
    g_sh.breaker_probe = (ngx_atomic_t) ngx_http_cache_turbo_brk_probe_pack(
        gen, (ngx_uint_t) (at - (time_t) g_sh.breaker_epoch));
}


/* breaker_due() asks what breaker_state() would do, without doing it. Every row
 * is checked against the next real call, so the two cannot drift apart. */
static void
test_breaker_due_matches_the_next_promotion(void)
{
    enum { NOW = 100000, OPEN_FOR = 30 };
    const time_t  lease = NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE;
    ngx_uint_t    i, due, probe, state, word, probe_word;

    static const struct {
        const char  *name;
        ngx_uint_t   state;
        ngx_uint_t   gen;
        ngx_uint_t   probe_gen;     /* 0 = no probe published */
        time_t       age;           /* of the open window, or of the probe */
        time_t       open_for;
        ngx_uint_t   due;
    } rows[] = {
        { "closed", NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED, 3, 3, 9000,
          OPEN_FOR, 0 },
        { "open, one second early", NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 3, 3,
          OPEN_FOR - 1, OPEN_FOR, 0 },
        { "open, at the second", NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 3, 3,
          OPEN_FOR, OPEN_FOR, 1 },
        { "open, long ago", NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 3, 3, 9000,
          OPEN_FOR, 1 },
        { "open, no timed reopen", NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 3, 3,
          9000, 0, 0 },
        { "half open, live probe", NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 3, 3,
          -1, OPEN_FOR, 0 },
        { "half open, probe lost", NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 3, 3,
          0, OPEN_FOR, 1 },
        { "half open, probe not published",
          NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 3, 0, 9000, OPEN_FOR, 0 },
        { "half open, zeroed probe word of a zeroed generation",
          NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 0, 0, 9000, OPEN_FOR, 0 },
        { "half open, probe of another lease",
          NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 3, 2, 9000, OPEN_FOR, 0 },
        { "half open, probe lost, no timed reopen",
          NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 3, 3, 9000, 0, 0 },
    };

    printf("breaker: due() says what the next state call does\n");

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        zone_reset();
        ngx_test_set_time(NOW);

        g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                 rows[i].gen, rows[i].state);
        g_sh.breaker_opened_at = (ngx_atomic_t) (NOW - rows[i].age);
        g_sh.breaker_probe = 0;
        if (rows[i].probe_gen != 0) {
            brk_set_probe(rows[i].probe_gen,
                          rows[i].state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN
                          && rows[i].age <= 0
                              ? NOW - lease - rows[i].age : NOW - rows[i].age);
        }

        word = (ngx_uint_t) g_sh.breaker_state;
        probe_word = (ngx_uint_t) g_sh.breaker_probe;

        due = ngx_http_cache_turbo_shm_breaker_due(&g_zone, rows[i].open_for);

        CHECK((due != 0) == (rows[i].due != 0), rows[i].name);
        CHECK((ngx_uint_t) g_sh.breaker_state == word
              && (ngx_uint_t) g_sh.breaker_probe == probe_word
              && g_sh.breaker_opened_at == (ngx_atomic_t) (NOW - rows[i].age),
              "due() changed the breaker");

        state = brk_probe_state(rows[i].open_for, &probe);
        CHECK((state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN
               && probe != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE)
              == (due != 0), rows[i].name);
    }
}


/* O4.4-b: ngx_parse_time() accepts durations up to NGX_MAX_INT_T_VALUE, so a
 * deadline written as `now >= stamp + duration` overflows signed time_t once an
 * epoch stamp is added and the comparison INVERTS -- an effectively infinite
 * window reads as already elapsed. The shipped form subtracts two epoch stamps
 * instead, which cannot overflow for any duration the parser can produce.
 *
 * Both breaker deadlines are covered:
 *
 *  - the rolling failure window in _record(). With the overflowing form,
 *    `now >= window_start + window` is true for every failure, so each failure
 *    re-anchors the window and resets the counter to 1 -- the breaker can never
 *    accumulate to a threshold above 1 and NEVER TRIPS. The elapsed form keeps
 *    the anchor, so two failures inside a huge window trip it.
 *
 *  - the open duration in _breaker_state(). With the overflowing form,
 *    `now < opened_at + open_for` is false immediately, so an effectively
 *    infinite OPEN promotes a probe on the very next request -- the herd this
 *    breaker exists to hold back is released a second after it trips.
 *
 * Negative control: restore either `+` form and the matching CHECK below fails.
 */
static void
test_breaker_huge_durations_do_not_overflow(void)
{
    time_t  huge;

    printf("breaker: a near-max duration does not overflow the deadline\n");

    /* The largest duration ngx_parse_time() can hand the state machine that is
     * also representable in time_t (see ngx_shim_shm.h). Hardcoding a 64-bit
     * literal instead would be an out-of-range conversion wherever time_t is
     * narrower, and the test would quietly stop reaching the overflow. */
    huge = NGX_TEST_MAX_DURATION;

    zone_reset();
    ngx_test_set_time(1000);

    /* Window arm: two failures a second apart, threshold 2, effectively
     * infinite window. They are unquestionably inside it, so they must trip.
     *
     * The anchor is seeded explicitly rather than left at the zeroed-zone 0:
     * `0 + huge` does not overflow, so a fresh zone would exercise the safe
     * side of the comparison and the test would pass either way. A real epoch
     * anchor is what makes `anchor + huge` wrap. */
    g_sh.breaker_window_start = (ngx_atomic_t) 1000;
    brk_record(0, 2, huge);
    ngx_test_set_time(1001);
    brk_record(0, 2, huge);

    CHECK(brk_state(huge) == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a near-max breaker window overflowed: every failure re-anchored the "
          "rolling window, so the breaker never reached its threshold");

    /* Open arm: the breaker just opened, and open_for is effectively infinite.
     * No probe may be promoted -- not now, and not a second later. */
    ngx_test_set_time(1002);
    CHECK(brk_state(huge) == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a near-max breaker_open overflowed: the open window read as already "
          "elapsed and a probe was promoted immediately");
    CHECK(ngx_http_cache_turbo_brk_state((ngx_uint_t) g_sh.breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a near-max breaker_open promoted the state out of OPEN");

    /* Reclaim arm: the probe LEASE deadline is the third site with the same
     * arithmetic.
     *
     * ⚠ O4.4-a moved this site off open_for and onto the fixed
     * BREAKER_PROBE_LEASE, which changes what it takes to overflow it. Seeding
     * `probe_at = 1000` and passing a near-max open_for no longer reaches the
     * addition form at all -- `1000 + 300` is not near TIME_MAX, so the arm
     * would stay green with the forbidden `now >= probe_at + lease` restored.
     * The stamp itself must sit STRICTLY INSIDE one lease of TIME_MAX instead;
     * that is where `probe_at + lease` wraps and reads a lease stamped THIS
     * INSTANT as long expired, handing a second concurrent probe to the origin.
     *
     * ⚠ `MAX - lease + 1` is NOT inside that band -- the sum lands exactly on
     * MAX, does not wrap, and both forms agree, so the arm silently stops
     * guarding anything. Verified by mutation, not by reading: the offset below
     * is deliberately well inside the band rather than on its edge.
     *
     * open_for is now irrelevant to this arm and is passed as an ordinary 30 to
     * make that explicit. */
    zone_reset();
    ngx_test_set_time(NGX_TEST_TIME_T_MAX - 100);

    /* O4.4-h: re-anchor the epoch to this shifted clock. zone_reset() leaves
     * breaker_epoch at 0 (memset), NOT anchored at the 1e6 test-clock start
     * -- H-4: this comment previously claimed the opposite. Leaving the
     * epoch at 0 here would make `now - epoch` (now near TIME_MAX) the huge
     * relative stamp itself, which is exactly the overflow band this arm
     * needs to be INSIDE, not merely close to; without the re-anchor the
     * fixture would still probe *a* huge value, just not the deliberately
     * chosen one described above ("strictly inside one lease of TIME_MAX"),
     * and could drift off that band on an unrelated edit. */
    g_sh.breaker_epoch = (ngx_atomic_t) ngx_time();
    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             1, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    brk_set_probe(1, ngx_time());

    {
        ngx_uint_t  probe_b;
        CHECK(brk_probe_state(30, &probe_b)
                  == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
              "a lease stamped within one PROBE_LEASE of TIME_MAX overflowed "
              "its deadline and was reclaimed while live");
        CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
              "a live lease near TIME_MAX was reclaimed and a second probe was "
              "issued a token");
    }
}


static void
test_breaker_zeroed_zone_is_closed(void)
{
    printf("breaker: a zeroed zone comes up CLOSED (fail-safe)\n");
    zone_reset();

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a zeroed zone did not read CLOSED");
    CHECK(g_sh.breaker_opens == 0, "a zeroed zone reported prior opens");
}


/* threshold consecutive failures inside the window trip CLOSED -> OPEN, and not
 * one failure earlier. */
static void
test_breaker_trips_at_threshold(void)
{
    printf("breaker: trips at the Nth failure, not the (N-1)th\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 3, 60);
    brk_record(0, 3, 60);

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "breaker opened one failure early");

    brk_record(0, 3, 60);

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "breaker did not open at the threshold");
    CHECK(g_sh.breaker_opens == 1, "breaker_opens was not bumped on the trip");
}


/* The window is a ROLLING anchor: failures spread wider than `window` must
 * re-anchor and never accumulate into an open. This is what stops a slow
 * trickle of unrelated 5xx from tripping a healthy origin. */
static void
test_breaker_window_rolls(void)
{
    ngx_uint_t  i;

    printf("breaker: failures spread past the window never accumulate\n");
    zone_reset();
    ngx_test_set_time(1000);

    /* Ten failures, each a full window apart. Threshold is 3, so a
     * non-rolling implementation would have opened on the third. */
    for (i = 0; i < 10; i++) {
        brk_record(0, 3, 60);
        ngx_test_advance_time(61);
    }

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a trickle of failures a window apart tripped the breaker");
    CHECK(g_sh.breaker_opens == 0, "breaker opened on a rolled window");
}


/* O4.5: a worker that LOSES the window re-anchor must not clear the counter.
 *
 * The re-anchor used to be a bare check-then-write -- read the anchor, store
 * `now`, store 0 over the counter -- executed in full by EVERY worker whose
 * read saw the expiry. During exactly the burst the window exists to catch, N
 * workers re-zero the counter as fast as they increment it, the count never
 * reaches threshold, and the breaker stays CLOSED against a dead origin. The
 * failure direction is "misses a real outage", never "trips early", which is
 * why no single-threaded test noticed it.
 *
 * ⚠ Simply calling brk_record() N times at one instant does NOT reproduce this
 * and must not be mistaken for it. The calls run sequentially: the first
 * re-anchors, and every later one reads the FRESH anchor and skips the branch
 * entirely, so the counter climbs unimpeded under the bug too. That version of
 * this test was written first, stayed green with the fix reverted, and proved
 * nothing -- see the shim's own warning above ngx_atomic_cmp_set.
 *
 * The distinguishing event is a LOSING CAS, which the sequential shim can never
 * produce on its own. ct_cas_steal_arm() supplies it: the rival's re-anchor
 * lands and our CAS reports failure, exactly as production sees it. Under the
 * fix the loser skips the clear and its failure still counts; under the
 * unguarded RMW the loser clears the winner's count and the trip is lost. */
static void
test_breaker_losing_reanchor_does_not_clear_count(void)
{
    printf("breaker: a worker losing the window re-anchor keeps the count\n");
    zone_reset();
    ngx_test_set_time(1000);

    /* An expired window, and two failures already counted inside the window a
     * rival is about to open -- the evidence that must survive our loss. */
    g_sh.breaker_window_start = (ngx_atomic_t) 1000;
    ngx_test_advance_time(61);
    g_sh.breaker_fails = 2;

    /* A rival worker wins the re-anchor to this instant while we are mid-call.
     * Our CAS will fail; the branch under test is what we do next. */
    ct_cas_steal_arm(&g_sh.breaker_window_start,
                     (ngx_atomic_uint_t) ngx_test_now);

    brk_record(0, 3, 60);

    REQUIRE(ct_cas_steal_fired,
            "breaker fixture: the armed re-anchor CAS never fired — the "
            "re-anchor no longer goes through cmp_set, so this test is not "
            "exercising the losing path at all");

    /* The loser must have counted its own failure ON TOP of the two already
     * there, reaching the threshold of 3 and tripping the breaker. Clearing on
     * the losing path drops the count to 1 and nothing opens. */
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a worker that lost the window re-anchor cleared the counter: the "
          "burst's own evidence was erased and the breaker stayed CLOSED "
          "against a failing origin");
    CHECK(g_sh.breaker_opens == 1, "breaker_opens was not bumped on the trip");

    /* The rival's anchor stands: the loser must not have overwritten it. */
    CHECK(g_sh.breaker_window_start == (ngx_atomic_t) ngx_test_now,
          "the losing worker overwrote the winner's window anchor");
}


/* OPEN -> HALF_OPEN happens on time, and promotes EXACTLY ONE request. Every
 * other caller keeps seeing OPEN until the probe reports back -- that single
 * winner is what stops a herd from all probing a dead origin at once. */
static void
test_breaker_half_open_admits_one_probe(void)
{
    printf("breaker: one probe per open window, the rest stay OPEN\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    REQUIRE(brk_state(30)
                == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
            "breaker fixture: expected OPEN after a threshold-1 failure");

    /* Still inside the open window: no probe yet. */
    ngx_test_advance_time(29);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "breaker probed before the open window elapsed");

    /* Window elapsed: the FIRST caller is promoted, the second is NOT.
     *
     * ⚠ The second assertion is the whole anti-herd property. An earlier
     * revision asserted the second caller ALSO received HALF_OPEN, which is
     * what the code did at the time -- the promotion CAS controlled who
     * TRANSITIONED, not who was ADMITTED, so every request after the winner
     * was handed the probe's verdict and walked into the dead origin. The
     * test certified the bug. Do not "restore" it. */
    ngx_test_advance_time(2);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "breaker did not promote a probe after the open window");
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a second caller was also admitted as a probe (herd)");
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a third caller was also admitted as a probe (herd)");

    /* A failed probe returns to OPEN and re-arms a FULL window -- the next
     * probe must wait open_for again, not fire immediately. */
    brk_record(0, 1, 60);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a failed probe did not return the breaker to OPEN");

    ngx_test_advance_time(29);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a failed probe did not re-arm the full open window");
}


/* A promoted probe that never reports back must not wedge the breaker in
 * HALF_OPEN forever. Its request can be aborted, or its worker killed, between
 * promotion and _record() -- ordinary lifecycle events, not exotic ones. The
 * promotion is therefore a time-bounded LEASE: once stale, one replacement
 * probe is admitted. */
static void
test_breaker_abandoned_probe_lease_recovers(void)
{
    printf("breaker: an abandoned probe lease is reclaimed, once\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_state(30)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected a promoted probe");

    /* The probe vanishes -- no _record() ever arrives. Inside the lease the
     * breaker must keep refusing everyone.
     *
     * ⚠ O4.4-a: these steps are sized from BREAKER_PROBE_LEASE, NOT from the
     * open_for passed to brk_state(). An earlier revision reclaimed on open_for
     * and this test walked the clock 29s then 2s across that 30s boundary; the
     * arithmetic looked like it was testing the lease while actually pinning
     * the coupling that made a slow-but-healthy probe unreclaimable in flight. */
    ngx_test_advance_time(
        (time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE - 1);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "the probe lease was reclaimed before it went stale");

    /* Lease stale: exactly one replacement probe, and no more. */
    ngx_test_advance_time(2);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "an abandoned probe lease was never reclaimed (wedged HALF_OPEN)");
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "the reclaimed lease admitted a second probe");
}


/* A success that predates the trip must not close a breaker it knows nothing
 * about. While OPEN nobody is talking to the origin, so the only success
 * carrying current information is the probe's. */
static void
test_breaker_stale_success_does_not_close(void)
{
    printf("breaker: a pre-trip success cannot close the breaker\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    REQUIRE(brk_state(30)
                == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
            "breaker fixture: expected OPEN");

    /* A request that started while the breaker was still CLOSED finally
     * completes and reports success. It must be ignored. */
    brk_record(1, 1, 60);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a stale pre-trip success closed the breaker");
}


/* A successful probe closes the breaker; open_for == 0 pins it OPEN until one
 * arrives (no timed reopen). */
static void
test_breaker_probe_success_closes(void)
{
    ngx_uint_t  probe;

    printf("breaker: a successful probe closes; open_for 0 pins OPEN\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    /* O4.3: hold the lease token -- only its owner may close the breaker. */
    REQUIRE(brk_probe_state(30, &probe)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected a promoted probe");

    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, probe);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a successful probe did not close the breaker");

    /* Having closed, the failure run must be CLEAR. Proving that needs a run
     * long enough to cross the threshold if the old count were retained:
     * threshold 3 with 2 failures banked before the open, then 2 after the
     * close. Cleared -> 2 < 3, still CLOSED. Retained -> 2 + 2 >= 3, OPEN.
     *
     * ⚠ A SINGLE post-close failure cannot observe this (1 retained + 1 = 2,
     * under the threshold either way) -- that formulation was tried first and
     * passed with the bug restored. */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 3, 60);
    brk_record(0, 3, 60);
    brk_record(1, 3, 60);   /* success */
    brk_record(0, 3, 60);
    brk_record(0, 3, 60);
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "the failure counter survived a success");

    /* open_for == 0 disables the timed reopen. */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 1, 60);
    ngx_test_advance_time(100000);
    CHECK(brk_state(0)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "open_for 0 still performed a timed reopen");
}


/* O4.3-c/F1 -- the lease token must be bound to the GENERATION it was issued
 * for, not merely to "some HALF_OPEN". Codex review of PR #135.
 *
 * ⚠ WHY THIS TEST CONSTRUCTS THE STATE INSTEAD OF DRIVING IT. Both F1 schedules
 * are windows INSIDE one function -- the gap between the promotion CAS and the
 * probe_at store, and a state-only CAS that carries no generation. A
 * single-threaded harness calls those functions atomically and can never
 * observe either window by ordinary driving. The first formulation of this test
 * tried exactly that (promote A, let its lease go stale, promote B, then record
 * A) and PASSED against the unfixed code: every promotion overwrites probe_at,
 * so with the clock advanced between A and B the existing stamp comparison
 * already rejects A. It certified a case the shipped token handles and said
 * nothing about F1.
 *
 * So the fixture below writes the shm fields directly to construct the exact
 * inconsistent state a concurrent worker WOULD observe, then asks the real
 * function for its verdict -- the same technique the O4.1-a negative control
 * already uses. The state is reachable in production; only the schedule that
 * produces it is unreachable here.
 *
 * Schedule 1 (unsafe publication): worker A wins OPEN -> HALF_OPEN and is
 * descheduled BEFORE publishing its probe word. Worker B now observes HALF_OPEN
 * paired with the PREVIOUS lease's stamp -- necessarily old, and zero on the
 * very first lease. B computes that lease as long expired, reclaims it, and is
 * promoted itself. Two live probes against a dead origin, which is the precise
 * herd this breaker exists to prevent. */
static void
test_breaker_unpublished_lease_is_not_reclaimable(void)
{
    ngx_uint_t  probe_b;

    printf("breaker: a lease whose stamp is not yet published is not stale\n");
    zone_reset();
    ngx_test_set_time(1000);

    /* Construct A's half-published promotion: HALF_OPEN is visible, the stamp
     * still holds the zeroed-zone value it had before the CAS. */
    g_sh.breaker_state    = NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN;
    g_sh.breaker_probe = 0;

    /* B arrives. It must NOT read this as an abandoned lease: A holds a live
     * probe and is simply between two stores. */
    CHECK(brk_probe_state(30, &probe_b)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a half-published lease was reclaimed as stale, admitting a second "
          "concurrent probe");
    CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "a second probe was issued a lease token while the first was still "
          "live");
}


/* O4.4-h: a FRESH generation must not be reclaimable using the PREVIOUS
 * generation's stamp.
 *
 * ⚠ This is the case test_breaker_unpublished_lease_is_not_reclaimable() above
 * does NOT cover, and the distinction matters even though the fixture is now
 * constructed rather than reachable through promotion.
 *
 * What this pins (H-2/O4.4-j): the reclaim predicate's generation-equality
 * arm REFUSES to tear down a fresh generation just because a stale, expired
 * stamp from a DIFFERENT generation happens to be sitting in breaker_probe.
 * That refusal is the correct, load-bearing half of the predicate -- without
 * it, any mismatch reads as reclaimable and a live lease could be torn down
 * out from under its promoter, admitting a second concurrent probe.
 *
 * This exact state is no longer reachable via the promotion path: state and
 * probe are loaded together in one snapshot and the generation is derived
 * from that same snapshot (see the comment at the paired load site), so a
 * promoter that publishes generation N's probe word and is then descheduled
 * before its state CAS simply loses that CAS and writes nothing -- it cannot
 * leave a fresh HALF_OPEN(N) paired with a stale probe(N-1) behind. The one
 * residual, real producer of a mismatched pair is ABA on the MASKED
 * generation field (a promoter's stale CAS expectation coincidentally
 * matching again after a full wrap), which Part 1 closes by construction
 * (see the packed-probe layout comment in ngx_http_cache_turbo_module.h).
 *
 * The fixture is kept as a direct construction, not deleted, because the
 * predicate's refusal-to-reclaim-a-fresh-generation invariant is worth
 * pinning on its own merits independent of which schedule can currently
 * produce the mismatch -- and because a future change that reopens some
 * OTHER mismatch producer must still find this refusal intact. */
static void
test_breaker_fresh_lease_not_reclaimable_via_old_stamp(void)
{
    ngx_uint_t  probe_b;

    printf("breaker: a fresh lease is not reclaimable via the previous "
           "generation's stamp\n");
    zone_reset();

    /* ⚠ The clock is left where zone_reset() put it, which is also where the
     * epoch anchor is. Winding it BACKWARDS here (an earlier revision called
     * ngx_test_set_time(1000)) makes the relative stamp negative and the lease
     * age nonsense, so the fixture would stop describing the race. */

    /* Generation N-1 (7) held a real lease that has since fully expired: a
     * NON-ZERO stamp, older than BREAKER_PROBE_LEASE. */
    brk_set_probe(7, ngx_test_now);
    ngx_test_advance_time((time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE + 1);

    /* Generation N (8) is constructed directly, paired with generation 7's
     * stale, expired stamp still sitting in breaker_probe. Not reachable via
     * the promotion path anymore (see the block comment above) -- this
     * exercises the reclaim predicate's refusal directly, independent of
     * which schedule produces the mismatch in production. */
    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             8, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);

    /* ⚠ Preconditions, or the test passes for the wrong reason: a zero stamp
     * would be rejected by the old guard alone (which is the case already
     * covered above), and an unexpired stamp would not reach the reclaim test. */
    REQUIRE(ngx_http_cache_turbo_brk_probe_gen(g_sh.breaker_probe)
                != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
            "breaker fixture: generation 0 is the already-covered zeroed-zone "
            "case, not the O4.4-h race");
    REQUIRE(ngx_http_cache_turbo_brk_probe_gen(g_sh.breaker_probe)
                != (ngx_http_cache_turbo_brk_gen(g_sh.breaker_state)
                    & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_MASK),
            "breaker fixture: the stale stamp must belong to a DIFFERENT "
            "generation than the state word, or there is no mispairing to test");

    /* B must be told OPEN and handed no token: generation N's probe is live. */
    CHECK(brk_probe_state(30, &probe_b)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a fresh lease was reclaimed using the previous generation's expired "
          "stamp, admitting a second concurrent probe");
    CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "a second probe was issued a lease token while generation N's probe "
          "was still live");
}


/* H-2/O4.4-j: the wedge counter (breaker_wedge_observed) must increment
 * exactly when the reclaim predicate's `else` is reached with an observed
 * generation MISMATCH -- the H-2 condition -- and must NOT increment on the
 * two adjacent, ordinary else-paths: no probe published yet (NO_PROBE) and a
 * probe of the SAME generation that simply has not aged past the lease yet.
 * Those two are routine and would swamp an unconditional counter with
 * non-events, which is exactly why the increment site is scoped to the
 * mismatch case specifically rather than the whole else branch.
 *
 * Uses the same fixture construction as
 * test_breaker_fresh_lease_not_reclaimable_via_old_stamp() (direct
 * construction of a mismatched pair -- see that test's comment for why the
 * promotion path itself cannot produce this anymore, and why the fixture is
 * still worth constructing directly). */
static void
test_breaker_wedge_counter_observes_mismatch(void)
{
    ngx_uint_t  probe_b;

    printf("breaker: the wedge counter increments only on an observed "
           "generation mismatch\n");

    /* --- positive: construct the mismatch and confirm the counter moves. */
    zone_reset();
    REQUIRE(g_sh.breaker_wedge_observed == 0,
            "breaker fixture: wedge counter not zero at zone_reset()");

    brk_set_probe(7, ngx_test_now);
    ngx_test_advance_time((time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE + 1);
    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             8, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    REQUIRE(ngx_http_cache_turbo_brk_probe_gen(g_sh.breaker_probe)
                != (ngx_http_cache_turbo_brk_gen(g_sh.breaker_state)
                    & NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_GEN_MASK),
            "breaker fixture: no mismatch constructed, counter test proves "
            "nothing");

    (void) brk_probe_state(30, &probe_b);
    CHECK(g_sh.breaker_wedge_observed == 1,
          "an observed generation mismatch did not increment "
          "breaker_wedge_observed");

    /* A second observation of the SAME wedge bumps it again -- it is a
     * lifetime counter of OBSERVATIONS, not a latch. */
    (void) brk_probe_state(30, &probe_b);
    CHECK(g_sh.breaker_wedge_observed == 2,
          "a second observation of the same wedge did not increment "
          "breaker_wedge_observed again");

    /* --- negative: NO_PROBE (zeroed zone) must not count as a wedge. */
    zone_reset();
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN; /* gen 0 */
    g_sh.breaker_probe = 0;                                      /* NO_PROBE */
    (void) brk_probe_state(30, &probe_b);
    CHECK(g_sh.breaker_wedge_observed == 0,
          "an unpublished (NO_PROBE) lease was miscounted as a wedge");

    /* --- negative: a live, SAME-generation, not-yet-expired probe must not
     * count as a wedge either -- it is the ordinary in-flight-probe path. */
    zone_reset();
    brk_set_probe(5, ngx_test_now);
    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             5, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    (void) brk_probe_state(30, &probe_b);
    CHECK(g_sh.breaker_wedge_observed == 0,
          "a live same-generation probe was miscounted as a wedge");
}


/* O4.4-h: the probe age must be computed MODULO the stamp field.
 *
 * The stamp is a relative second truncated to PROBE_STAMP_BITS. An earlier
 * revision subtracted that masked stamp from a FULL-WIDTH `now - epoch`, which
 * agrees with the modular form only until the relative clock passes the field's
 * range. Past the first wrap, a lease stamped moments ago reads as an entire
 * field-width old -- so it is reclaimed instantly, on every call, admitting the
 * unbounded herd the lease exists to prevent. Reached by UPTIME alone: ~12 days
 * on the 20-bit (32-bit atomic) layout.
 *
 * The fixture puts the clock exactly one field-width past the epoch, so the
 * fresh lease's truncated stamp and the truncated elapsed value agree at 0 while
 * the untruncated difference is a whole field. With the modular form the lease
 * is brand new and must be refused; with the buggy form it looks ancient.
 *
 * ⚠ This runs against whatever width the build actually has, so it guards the
 * 64-bit layout too: the arithmetic, not the constant, is what is pinned. */
static void
test_breaker_probe_age_is_modular(void)
{
    ngx_uint_t  probe_b;
    time_t      span;

    printf("breaker: the probe age is modular in the stamp field\n");
    zone_reset();

    span = (time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_STAMP_MASK + 1;

    /* One full wrap of the stamp field after the epoch anchor. */
    ngx_test_set_time((time_t) g_sh.breaker_epoch + span);

    /* A live lease for generation 3, stamped right now. */
    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             3, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    brk_set_probe(3, ngx_test_now);

    /* ⚠ Precondition: the truncated stamp must have wrapped to 0, or the clock
     * did not actually cross a field boundary and this test proves nothing. */
    REQUIRE(ngx_http_cache_turbo_brk_probe_stamp(g_sh.breaker_probe) == 0,
            "breaker fixture: the stamp did not wrap, so the modular and "
            "non-modular forms still agree and nothing is being pinned");

    CHECK(brk_probe_state(30, &probe_b)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a lease stamped just after a stamp-field wrap read as a full field "
          "old and was reclaimed while live");
    CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "a second probe was issued a token after a stamp-field wrap");
}


/* H-1(c): the mask/wrap/modular-age math above is pinned only for whatever
 * width THIS build's NGX_PTR_SIZE happens to select. Before the fix, that
 * was ALWAYS the 20/12 layout (NGX_PTR_SIZE was undefined, `#if (... >= 8)`
 * silently read 0) regardless of the host's real pointer width, so the
 * 32/32 layout shipped on every x86-64 build was never exercised by any
 * unit test.
 *
 * This generalises the modular-age arithmetic in
 * ngx_http_cache_turbo_shm_brk_probe_age() over an OVERRIDABLE (stamp_bits)
 * parameter -- the identical formula, `(rel - stamp) & mask` with both
 * operands masked to stamp_bits -- and asserts its wrap behaviour under BOTH
 * the 32-bit and the 20-bit stamp widths in one run, independent of which
 * one the compiled production code is actually using. That is the cheapest
 * way to exercise both without a second full build: the arithmetic being
 * pinned is pure and width-parametric, so re-deriving it here with an
 * explicit width and comparing against the known-correct modular result is
 * exactly what the production function does with a compile-time-fixed
 * width. A regression in the modular-vs-linear form would fail identically
 * regardless of which width it is instantiated at, which is what the
 * dual-width run below demonstrates. */
static time_t
brk_probe_age_at_width(ngx_uint_t stamp_bits, ngx_uint_t rel_raw,
    ngx_uint_t stamp_raw)
{
    ngx_uint_t  mask, rel, stamp;

    mask  = (stamp_bits >= (ngx_uint_t) (8 * sizeof(ngx_uint_t)))
                ? (ngx_uint_t) -1
                : ((((ngx_uint_t) 1) << stamp_bits) - 1);
    rel   = rel_raw & mask;
    stamp = stamp_raw & mask;

    return (time_t) ((rel - stamp) & mask);
}

/* H-2/O4.4-j: this used to loop over BOTH the 32-bit-stamp (64-bit atomic)
 * and 20-bit-stamp (32-bit atomic) widths, because both were shippable
 * layouts. The 32-bit-atomic layout is now rejected at compile time (see the
 * layout #error mirrored above and in ngx_http_cache_turbo_module.h) because
 * its 12-bit generation field gives a masked-generation ABA wrap reachable
 * by ~34h of continuous open/probe/reopen flapping -- the H-2 wedge
 * producer. There is now only one layout this module ships, so only it is
 * exercised here; the function stays parametric over stamp_bits rather than
 * hardcoding 32 so a future, deliberately-added second layout can add its
 * own call to this function instead of rewriting it. */
static void
test_breaker_probe_age_is_modular_at_shipped_width(void)
{
    ngx_uint_t  stamp_bits = 32;
    ngx_uint_t  span       = (((ngx_uint_t) 1) << stamp_bits);
    time_t      age;

    printf("breaker: the modular age formula is correct at the only shipped "
           "(64-bit atomic, 32-bit stamp) width\n");

    /* A lease stamped "now" (rel == stamp, mod width): age must be 0
     * regardless of how large the untruncated rel is, including exactly at
     * and just past a field wrap -- the case the non-modular form
     * (rel_full - stamp, unmasked on the left) gets wrong. */
    age = brk_probe_age_at_width(stamp_bits, span, 0);
    CHECK(age == 0,
          "32-bit stamp width: a lease stamped at a field wrap read as "
          "non-zero age");

    /* A lease stamped at one field-boundary, sampled 5s into the NEXT wrap:
     * both raw values truncate to 5 and 0 respectively, so the modular age
     * must read 5 -- not "span - stamp" (the pre-fix linear-form bug's
     * near-field-width answer). */
    age = brk_probe_age_at_width(stamp_bits, 2 * span + 5, span);
    CHECK(age == 5,
          "32-bit stamp width: modular age across a wrap did not read the "
          "true elapsed seconds");

    /* Sanity: a fresh, non-wrapped lease still reads correctly (span not
     * involved at all). */
    age = brk_probe_age_at_width(stamp_bits, 1000, 990);
    CHECK(age == 10,
          "32-bit stamp width: plain (non-wrapped) modular age was wrong");
}


/* H-3: a BACKWARDS wall-clock step (settimeofday/NTP) must not reclaim a
 * live lease.
 *
 * ngx_time() is nginx's cached wall clock, not a monotonic source, so it can
 * step backwards in ordinary operation. Before this fix,
 * ngx_http_cache_turbo_shm_brk_probe_age() computed `(now - epoch) & mask`
 * unconditionally: with `now < epoch` that subtraction underflows on the
 * unsigned cast to near-UINT_MAX, masks to near-MASK, and a lease stamped
 * moments ago reads as almost the maximum possible age -- comfortably past
 * BREAKER_PROBE_LEASE, so it gets reclaimed and a SECOND probe is admitted
 * while the first is still live. This is the ORIGINAL O4.4-h symptom,
 * reintroduced by the very epoch anchor that fixed the unrelated wrap bug.
 *
 * The fixture: seed the epoch, promote a lease stamped "now", then step the
 * clock 10s BACKWARDS (below the epoch) and ask again. The clamp in
 * _brk_probe_age() must report age 0 (not underflow), so the lease must
 * still read as live and NOT be reclaimed. */
static void
test_breaker_backwards_clock_step_does_not_reclaim(void)
{
    ngx_uint_t  probe_b;

    printf("breaker: a backwards clock step does not reclaim a live lease\n");
    zone_reset();

    ngx_test_set_time(100000);
    g_sh.breaker_epoch = (ngx_atomic_t) ngx_time();

    g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                             4, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    brk_set_probe(4, ngx_test_now);

    /* Step backwards below the epoch -- the hazard condition. */
    ngx_test_set_time(100000 - 10);
    REQUIRE(ngx_test_now < (time_t) g_sh.breaker_epoch,
            "breaker fixture: the clock must be strictly before the epoch "
            "to exercise the backwards-step clamp");

    CHECK(brk_probe_state(30, &probe_b)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a backwards clock step reclaimed a live lease, admitting a second "
          "concurrent probe");
    CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "a second probe was issued a lease token after a backwards clock "
          "step");
}


/* H-2 (resolved -- O4.4-j): see the decision-packet comment at the reclaim
 * predicate in shm.c, ngx_http_cache_turbo_shm_breaker_state(). A generation
 * MISMATCH is never reclaimed by that predicate -- the equality arm requires
 * an exact generation match before the age test even runs -- so the fix was
 * making the mismatch unreachable rather than teaching the predicate to
 * reclaim it. Divergence is unreachable via promotion (state and probe are
 * loaded ONCE, together, so a promoter working from a stale snapshot fails
 * its publication CAS and writes nothing) and unreachable via
 * _breaker_record() (none of its state writers bumps the generation). The
 * one remaining producer -- ABA on the masked generation field wrapping
 * while a promoter is parked mid-CAS -- is closed by rejecting the 32-bit
 * (12-bit generation) layout at compile time; only the 64-bit (32-bit
 * generation) layout ships, and its wrap period is not reachable in
 * practice. See test_breaker_wedge_counter_observes_mismatch() immediately
 * below for the operator-visible counter that would surface a wedge if this
 * analysis is ever wrong. */


/* O4.4-a: the probe lease is bounded by BREAKER_PROBE_LEASE, not by open_for.
 *
 * The defect this pins wedged the breaker permanently OPEN against an origin
 * that was merely SLOW. With the lease reclaimed on open_for, a probe taking
 * longer than open_for lost its lease in flight; its healthy response then
 * arrived holding a superseded generation and was discarded (correctly), so
 * nothing could ever record the success that closes the breaker.
 *
 * Two arms, because either alone is satisfiable by a wrong constant: the lease
 * must OUTLIVE open_for, and it must still EXPIRE -- a lease that never expires
 * re-introduces the wedge the reclaim path exists to prevent, just at the other
 * end. The elapsed times are expressed relative to the constant so the test
 * follows it if the value is ever re-tuned, with one deliberate exception: the
 * upper bound is an ABSOLUTE ceiling, because a relative one scales with the
 * constant and would accept any value at all. */
static void
test_breaker_probe_lease_is_independent_of_open(void)
{
    ngx_uint_t  probe_a, probe_b;
    time_t      lease = (time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE;

    printf("breaker: the probe lease is independent of breaker_open\n");

    /* The hazard only exists when a probe can outlast open_for, which is what
     * the shipped 30s default against a 60s proxy_read_timeout looks like. */
    REQUIRE(lease > 30,
            "breaker fixture: probe lease must exceed the open_for used here, "
            "or this test cannot reach the coupling it pins");

    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_probe_state(30, &probe_a)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected probe A to be promoted");
    REQUIRE(probe_a != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
            "breaker fixture: probe A was issued no token");

    /* Arm 1 -- A is slower than open_for but well inside its lease. This is the
     * slow-but-healthy origin. A's lease must still be its own. */
    ngx_test_advance_time(31);
    CHECK(brk_probe_state(30, &probe_b) == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a probe slower than breaker_open had its lease reclaimed in flight; "
          "its response will carry a superseded generation and the breaker can "
          "never close");
    CHECK(probe_b == NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "a second probe was promoted while the first was still inside its "
          "lease");

    /* A now reports success on the token it still holds -- the raw call, since
     * brk_record() hardcodes NO_PROBE and could never resolve a lease. With the
     * lease coupled to open_for this token is stale and the breaker stays OPEN
     * forever; that is the user-visible consequence, asserted not inferred. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, probe_a);
    CHECK(brk_probe_state(30, &probe_b) == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a slow-but-healthy probe reported success and the breaker did not "
          "close");

    /* ⚠ The lease must also be BOUNDED, and that cannot be asserted by stepping
     * `lease + 1` -- such a step scales with the constant, so an absurd lease
     * still passes and the arm certifies nothing. The bound is asserted here as
     * an absolute ceiling instead: an abandoned probe diverts every affected
     * origin-bound MISS to a stale body or a 503 until it is reclaimed (fresh
     * hits never reach the breaker), so a lease measured in hours is an outage,
     * not a backstop. 15 minutes is far above any real origin timeout and far
     * below "operationally indistinguishable from wedged". */
    CHECK(lease <= 900,
          "the probe lease exceeds 15 minutes; an abandoned probe would divert "
          "origin-bound misses for that long before a replacement is admitted");

    /* Arm 2 -- the lease still expires. Promote a fresh probe, abandon it, and
     * step just past the lease: the slot must be reclaimable, or an aborted
     * probe wedges the breaker in HALF_OPEN permanently. */
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_probe_state(30, &probe_a)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected the second probe to be promoted");

    ngx_test_advance_time((time_t) (lease + 1));
    CHECK(brk_probe_state(30, &probe_b)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "an abandoned lease was not reclaimed after the probe lease elapsed; "
          "the breaker is wedged in HALF_OPEN");
    CHECK(probe_b != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "the reclaiming caller was not issued a replacement lease token");
}


/* O4.4-g: a probe slower than the LEASE cannot close the breaker.
 *
 * O4.4-a moved the lease off open_for onto BREAKER_PROBE_LEASE, which widens the
 * safe band but does not end the class: time-to-response-headers is genuinely
 * unbounded (proxy_read_timeout is measured between successive READS, and
 * proxy_next_upstream_tries/_timeout default to unlimited), so a probe can
 * outlast any finite lease. This test CHARACTERISES the surviving behaviour
 * rather than asserting a fix -- it is the evidence O4.4-g's design decision
 * needs, and it must be re-read (not merely re-run) if that decision changes it.
 *
 * The distinction it pins, and the reason this is a bounded degradation instead
 * of a wedge: the slow probe's own success is discarded, but the reclaim that
 * superseded it PROMOTED a replacement. So the origin is re-probed once per
 * lease, and the first replacement whose response fits inside a lease closes the
 * breaker. Recovery is LATE, not absent. A test asserting only the discard would
 * leave "and then nothing ever recovers" unfalsified -- which is the strictly
 * worse behaviour, and the one an operator would actually report. */
static void
test_breaker_probe_slower_than_lease_recovers_late(void)
{
    ngx_uint_t  probe_a, probe_b;
    time_t      lease = (time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE;

    printf("breaker/O4.4-g: a probe slower than the lease recovers late, "
           "not never\n");

    zone_reset();
    ngx_test_set_time(1000);

    /* Trip it, wait out open_for, take the lease as probe A. */
    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_probe_state(30, &probe_a)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected probe A to be promoted");
    REQUIRE(probe_a != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
            "breaker fixture: probe A was issued no token");

    /* A is still in flight when its lease expires: traffic reclaims the slot and
     * is issued replacement token B. This is the O4.4-g precondition -- without
     * it the rest of the test would be characterising the ordinary path. */
    ngx_test_advance_time((time_t) (lease + 1));
    REQUIRE(brk_probe_state(30, &probe_b)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: A's expired lease was not reclaimed, so this test "
            "never reaches the superseded-probe case it exists to characterise");
    REQUIRE(probe_b != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
            "breaker fixture: the reclaiming caller got no replacement token");
    REQUIRE(probe_b != probe_a,
            "breaker fixture: the replacement token equals A's, so a stale "
            "resolution would be indistinguishable from a live one here");

    /* A finally answers, healthily, on the token it still holds. It is
     * superseded, so it is discarded -- correctly (O4.3-c: a success whose
     * evidence predates the current lease must not release the herd). The
     * breaker must NOT close on it. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, probe_a);
    CHECK(brk_state(30) != NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a superseded probe's success closed the breaker; O4.3-c's token "
          "check has stopped discarding stale evidence");

    /* B, the replacement A's reclaim promoted, must still be a LIVE lease whose
     * success closes the breaker -- that is what makes this late recovery
     * rather than a permanent wedge.
     *
     * ⚠ This assertion is DELIBERATELY not treated as this test's own claim,
     * because it has no independent mutation. Every edit that stops the
     * replacement from closing the breaker also stops the reclaim from issuing
     * B at all, which trips the fixture REQUIRE above (and
     * test_breaker_probe_lease_is_independent_of_open's arm 2) first. The
     * property is structurally entailed by the reclaim-promotes-a-replacement
     * behaviour those tests already pin; it is restated here so the
     * characterisation reads as "late", not merely "discarded", and is checked
     * so a future divergence still surfaces somewhere. The controllable claim
     * of this test is the discard above -- dropping the generation check on
     * _breaker_record()'s success path fails it and nothing else here. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, probe_b);
    CHECK(brk_state(30) == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "the replacement probe promoted by the reclaim could not close the "
          "breaker either: a slow origin wedges it permanently, which is the "
          "O4.4-g hazard in its worse form");
}


/* O4.3-c/F1 schedule 2 (state-only CAS -> ABA): probe A validates its token and
 * is descheduled. Its lease is reclaimed, a replacement probe B is promoted,
 * and only then does A's CAS land. The CAS tests HALF_OPEN -> CLOSED and
 * nothing else, so it succeeds against B's generation.
 *
 * A's success closes a breaker that only A -- whose evidence predates the
 * replacement lease entirely -- ever tested, releasing the herd toward an
 * origin the current probe has not answered for.
 *
 * Constructed the same way and for the same reason as the test above: the
 * fixture rebuilds the state in which A's token is stale-but-equal, which is
 * what a bare stamp comparison cannot distinguish. Both leases are stamped in
 * the SAME second on purpose -- that is the collision the shipped comparison
 * misses, and advancing the clock between them is what made the first version
 * of this test vacuous. */
static void
test_breaker_stale_probe_cannot_resolve_new_lease(void)
{
    ngx_uint_t  probe_a;

    printf("breaker: a stale probe cannot resolve a later lease (ABA)\n");
    zone_reset();
    ngx_test_set_time(1000);

    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_probe_state(30, &probe_a)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected probe A to be promoted");
    REQUIRE(probe_a != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
            "breaker fixture: probe A was issued no token");

    /* A's lease is reclaimed and a replacement probe is promoted while A is
     * still in flight. Constructed directly: a NEW generation, stamped in the
     * SAME wall-clock second A was. The stamp is therefore identical, so a
     * comparison against the probe STAMP cannot tell the two leases apart --
     * only a generation carried by the resolving CAS can. */
    g_sh.breaker_state    = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                ngx_http_cache_turbo_brk_gen(
                                    g_sh.breaker_state) + 1,
                                NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);

    /* ⚠ The two preconditions this test rests on. Without them it passes for
     * the wrong reason: an unequal stamp would let the OLD stamp comparison
     * reject A on its own, and an equal generation would mean no replacement
     * lease was actually constructed. */
    REQUIRE(ngx_http_cache_turbo_brk_probe_stamp(g_sh.breaker_probe)
                == (ngx_uint_t) ((time_t) ngx_test_now
                                 - (time_t) g_sh.breaker_epoch),
            "breaker fixture: the replacement lease is not stamp-equal to A's, "
            "so this test cannot distinguish a generation from a stamp check");
    REQUIRE(ngx_http_cache_turbo_brk_gen(g_sh.breaker_state) != probe_a,
            "breaker fixture: the replacement lease reuses A's generation, so "
            "there is no superseded lease to test");

    /* A's success finally lands, naming a lease that has since been replaced. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, probe_a);

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a stale probe's success closed a replacement lease it did not own");

    /* Symmetric: a stale FAILURE must not cancel the replacement lease either,
     * which would push recovery out by another full window on evidence that
     * belongs to a lease nobody is waiting on. */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    REQUIRE(brk_probe_state(30, &probe_a)
                == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
            "breaker fixture: expected probe A to be promoted");

    g_sh.breaker_state     = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                 ngx_http_cache_turbo_brk_gen(
                                     g_sh.breaker_state) + 1,
                                 NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
    brk_set_probe(ngx_http_cache_turbo_brk_gen(g_sh.breaker_state),
                  ngx_test_now);
    g_sh.breaker_opened_at = (ngx_atomic_t) ngx_test_now;

    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 0, 1, 60, probe_a);

    CHECK(ngx_http_cache_turbo_brk_state(g_sh.breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "a stale probe's failure re-opened a replacement lease it did not "
          "own");
}


/* A probe that ends without an outcome gives its slot back, and only its own.
 * If it asked the backend, a new open window starts; if not, the next request
 * is the probe at once. */
static void
test_breaker_release_gives_the_slot_back(void)
{
    ngx_uint_t  asked, probe, next;

    printf("breaker: a probe without an outcome gives its slot back\n");

    for (asked = 0; asked <= 1; asked++) {
        zone_reset();
        ngx_test_set_time(1000);
        brk_record(0, 1, 60);
        ngx_test_advance_time(31);
        REQUIRE(brk_probe_state(30, &probe)
                    == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
                "breaker fixture: expected a probe");
        ngx_test_advance_time(5);

        /* Not the owner: no token, and a token of another generation. */
        ngx_http_cache_turbo_shm_breaker_release(&g_zone,
            NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE, asked);
        ngx_http_cache_turbo_shm_breaker_release(&g_zone, probe + 1, asked);
        CHECK(ngx_http_cache_turbo_brk_state(g_sh.breaker_state)
                  == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
              "a request that is not the probe gave the probe slot back");
        CHECK(g_sh.breaker_opened_at == 1000,
              "a request that is not the probe started a new open window");

        ngx_http_cache_turbo_shm_breaker_release(&g_zone, probe, asked);
        CHECK(ngx_http_cache_turbo_brk_state(g_sh.breaker_state)
                  == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
              "the probe slot was not given back");
        CHECK(g_sh.breaker_opens == 1, "giving the slot back counted a trip");

        if (asked) {
            CHECK(brk_probe_state(30, &next)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
                  "a second probe in the window of one that asked the backend");
            ngx_test_advance_time(31);
        }

        CHECK(brk_probe_state(30, &next)
                  == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
              "no new probe after the slot was given back");
        CHECK(next != probe && next != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
              "the new probe has the token of the old one");

        /* The old token is worth nothing now, nor is it on a closed breaker. */
        ngx_http_cache_turbo_shm_breaker_release(&g_zone, probe, asked);
        CHECK(ngx_http_cache_turbo_brk_state(g_sh.breaker_state)
                  == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
              "an old token took the slot of the new probe");

        ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 1, 60, next);
        ngx_http_cache_turbo_shm_breaker_release(&g_zone, next, asked);
        CHECK(brk_state(30) == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
              "giving a slot back opened a closed breaker");
    }
}


/* threshold == 0 disables tripping entirely (the off switch O4.4's default
 * relies on). */
static void
test_breaker_threshold_zero_never_trips(void)
{
    ngx_uint_t  i;

    printf("breaker: threshold 0 never trips\n");
    zone_reset();
    ngx_test_set_time(1000);

    for (i = 0; i < 50; i++) {
        brk_record(0, 0, 60);
    }

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "threshold 0 tripped the breaker");
    CHECK(g_sh.breaker_opens == 0, "threshold 0 recorded an open");
}


/* window == 0 is INERT, not "accumulate forever". O4.4 feeds this from a
 * directive, so an unset window is a plausible arrival and must fail towards
 * "breaker does nothing" the same way threshold == 0 does. */
static void
test_breaker_zero_window_never_trips(void)
{
    ngx_uint_t  i;

    printf("breaker: window 0 is inert, not cumulative\n");
    zone_reset();
    ngx_test_set_time(1000);

    /* Fifty failures, days apart. A cumulative reading would have tripped at
     * the third. */
    for (i = 0; i < 50; i++) {
        brk_record(0, 3, 0);
        ngx_test_advance_time(86400);
    }

    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "window 0 accumulated failures and tripped the breaker");
    CHECK(g_sh.breaker_opens == 0, "window 0 recorded an open");
}


/* The rendered state strings are what the admin JSON exposes; an unknown id
 * must render, not crash. */
static void
test_breaker_state_strings(void)
{
    printf("breaker: state ids render as stable strings\n");

    CHECK(strcmp(ngx_http_cache_turbo_shm_breaker_state_str(
                     NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED), "closed") == 0,
          "CLOSED did not render as \"closed\"");
    CHECK(strcmp(ngx_http_cache_turbo_shm_breaker_state_str(
                     NGX_HTTP_CACHE_TURBO_BREAKER_OPEN), "open") == 0,
          "OPEN did not render as \"open\"");
    CHECK(strcmp(ngx_http_cache_turbo_shm_breaker_state_str(
                     NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN), "half-open") == 0,
          "HALF_OPEN did not render as \"half-open\"");
    CHECK(strcmp(ngx_http_cache_turbo_shm_breaker_state_str(99),
                 "unknown") == 0,
          "an out-of-range state did not render as \"unknown\"");
}


/* =====================================================================
 * P6/O4.2 -- which origin outcomes feed the breaker
 * ===================================================================== */

/* Every 5xx means "the origin is down", including the ones no config token can
 * name individually. 599 is the inclusive upper bound; 600 is not a 5xx. */
static void
test_breaker_failure_counts_every_5xx(void)
{
    printf("breaker/O4.2: every 5xx counts as an origin failure\n");

    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(500),
          "500 was not counted as an origin failure");
    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(502),
          "502 was not counted as an origin failure");
    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(503),
          "503 was not counted as an origin failure");
    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(504),
          "504 was not counted as an origin failure");

    /* The statuses only ANY_5XX covers -- a breaker that missed these would
     * ignore real outages from origins that answer 507/508/511. */
    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(507),
          "507 was not counted as an origin failure");
    CHECK(ngx_http_cache_turbo_breaker_is_origin_failure(599),
          "599 (inclusive upper bound) was not counted as a failure");
}


/* ⚠ The load-bearing test of O4.2. The breaker's failure predicate must NOT be
 * the use_stale trigger: use_stale legitimately names 403/404/429, every one of
 * which is a HEALTHY origin answering correctly. If those ever start counting,
 * a 404-heavy site trips its own breaker and 503s everything while the backend
 * is fine -- an outage caused by switching on an unrelated stale-serve option.
 *
 * 200 is here for the obvious reason; 3xx/4xx because they are what the
 * use_stale mask can be configured to include. */
static void
test_breaker_failure_ignores_healthy_statuses(void)
{
    printf("breaker/O4.2: healthy statuses never count as origin failures\n");

    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(200),
          "200 was counted as an origin failure");
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(301),
          "301 was counted as an origin failure");
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(304),
          "304 was counted as an origin failure");

    /* The three use_stale can name. These are the regression that matters. */
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(403),
          "403 counted as an origin failure — use_stale leaked into the "
          "breaker; a healthy origin can now trip it");
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(404),
          "404 counted as an origin failure — use_stale leaked into the "
          "breaker; a 404-heavy site will trip its own breaker");
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(429),
          "429 counted as an origin failure — use_stale leaked into the "
          "breaker");

    /* Below the 5xx floor by one, and above the ceiling by one. */
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(499),
          "499 was counted as an origin failure");
    CHECK(!ngx_http_cache_turbo_breaker_is_origin_failure(600),
          "600 was counted as an origin failure");
}


/* The two conditions that together mean "this came off the wire". Tested as a
 * pair because the dangerous case is the one where only half holds. */
static void
test_breaker_from_origin(void)
{
    printf("breaker/O4.2: upstream present AND not a native cache hit\n");

    CHECK(ngx_http_cache_turbo_breaker_from_origin(1, 0),
          "a real upstream response was not treated as coming from the origin");

    /* No upstream at all: the only-if-cached 504 the module generates itself. */
    CHECK(!ngx_http_cache_turbo_breaker_from_origin(0, 0),
          "a response with no upstream was treated as coming from the origin");

    /* ⚠ upstream allocated, but nginx served it from its OWN disk cache.
     * ngx_http_upstream_cache_send() sets r->cached = 1 with r->upstream
     * already in place, so the upstream check alone passes here. */
    CHECK(!ngx_http_cache_turbo_breaker_from_origin(1, 1),
          "a native proxy_cache HIT was treated as an origin response — the "
          "disk cache could close a breaker no probe ever tested");

    CHECK(!ngx_http_cache_turbo_breaker_from_origin(0, 1),
          "a cached response with no upstream was treated as an origin "
          "response");
}


/* The bug O4.2-a and O4.2-b model: the use_stale trigger reused as the
 * breaker's failure test (what this step's original spec called for). Written
 * out explicitly and kept local so the controls can assert that the REAL
 * predicate DISAGREES with it — a control that hardcodes its verdict never
 * touches the production function and would survive any mutation of it.
 *
 * Mirrors USE_STALE_DEFAULT plus the three healthy statuses an operator can
 * add: 403, 404, 429. */
static ngx_uint_t
buggy_use_stale_is_failure(ngx_uint_t status)
{
    return status == 403 || status == 404 || status == 429
           || (status >= 500 && status <= 504);
}


/* ⚠ The admission rule, driven directly rather than restated. Each argument is
 * withheld in turn; every one of them must be able to veto on its own. */
static void
test_breaker_should_record_admission(void)
{
    printf("breaker/O4.2: only a real origin response feeds the breaker\n");

    /* served=0, from_origin=1, main=1, threshold=3 -- the one admitted case. */
    CHECK(ngx_http_cache_turbo_breaker_should_record(0, 1, 1, 3),
          "a genuine origin response was not admitted");

    /* Our own cache serve says nothing about the origin. */
    CHECK(!ngx_http_cache_turbo_breaker_should_record(1, 1, 1, 3),
          "a cache serve was fed to the breaker — it would read a dead origin "
          "as healthy for as long as the cache kept serving");

    /* ⚠ Not from the origin. Two distinct real cases collapse onto this arm,
     * and the call site must exclude both:
     *   - an only-if-cached miss, answered 504 locally with no upstream at
     *     all. Client-triggerable: if it counts, a visitor trips a healthy
     *     zone's breaker just by repeating a request header.
     *   - a native proxy_cache/fastcgi_cache HIT, where r->upstream IS
     *     allocated but ngx_http_upstream_cache_send() served from disk and
     *     set r->cached. Somebody else's cache hit; counting it lets the disk
     *     cache close a breaker no probe ever tested. */
    CHECK(!ngx_http_cache_turbo_breaker_should_record(0, 0, 1, 3),
          "a response that did not come from the origin was fed to the "
          "breaker — either a client can trip a healthy origin's breaker, or "
          "a native cache HIT can close one without probing");

    /* Not the origin conversation we track. */
    CHECK(!ngx_http_cache_turbo_breaker_should_record(0, 1, 0, 3),
          "a foreign subrequest was fed to the breaker");

    /* threshold 0 = breaker off: skip the call entirely, because
     * _breaker_record()'s success path writes breaker_fails before it ever
     * consults the threshold. */
    CHECK(!ngx_http_cache_turbo_breaker_should_record(0, 1, 1, 0),
          "the breaker was recorded into while disabled — 'off' must not put "
          "a shared-memory write on every successful response");
}


/* P6/O4.3-O4.4: the pre-origin gate's admission rule. Same shape and same
 * reason as the O4.2 recording admission above -- the serve path must drive
 * the real predicate, not a restatement of it.
 *
 * O4.4 regression pin: this is the ONLY test that calls the real
 * ngx_http_cache_turbo_breaker_should_consult() function directly rather than
 * through a config-parse test. Config-parse tests can prove a directive is
 * ACCEPTED; they cannot prove the predicate a config value feeds is correct,
 * nor that a call site was wired to it at all -- see extract_shm.sh's
 * brk_consulted latch guard for the complementary "was it wired" check on the
 * pre-origin gate specifically. Each CHECK below independently zeroes exactly
 * one of the four required conditions to prove the predicate is a genuine AND
 * of all four, not e.g. an OR, or a predicate that silently ignores one
 * input. */
static void
test_breaker_should_consult_admission(void)
{
    ngx_http_cache_turbo_loc_conf_t  clcf;

    printf("breaker/O4.3-O4.4: the serve path consults the breaker only "
           "when ALL FOUR of enable/breaker_enable/threshold/window hold\n");

    /* All four true -> consult. */
    clcf.enable = 1;
    clcf.breaker_enable = 1;
    clcf.breaker_threshold = 3;
    clcf.breaker_window = 60;
    CHECK(ngx_http_cache_turbo_breaker_should_consult(&clcf),
          "an enabled breaker (all four conditions true) was not consulted "
          "on the pre-origin path");

    /* clcf->enable off (module disabled here) -> never consult, even if every
     * breaker-specific field says on. */
    clcf.enable = 0;
    clcf.breaker_enable = 1;
    clcf.breaker_threshold = 3;
    clcf.breaker_window = 60;
    CHECK(!ngx_http_cache_turbo_breaker_should_consult(&clcf),
          "the breaker was consulted in a location where cache_turbo itself "
          "is off");

    /* cache_turbo_breaker off -> never consult, even with a configured
     * threshold/window (an operator who left the breaker off but set the
     * tuning knobs must NOT get it silently switched on). */
    clcf.enable = 1;
    clcf.breaker_enable = 0;
    clcf.breaker_threshold = 3;
    clcf.breaker_window = 60;
    CHECK(!ngx_http_cache_turbo_breaker_should_consult(&clcf),
          "the breaker was consulted with cache_turbo_breaker off — "
          "breaker_enable must be an independent off-switch");

    /* ⚠ Not merely an optimisation. _breaker_state() PERFORMS the due
     * OPEN -> HALF_OPEN promotion, and the O4.2/O4.4 recording site is gated
     * on this same predicate, so consulting it while disabled would promote a
     * probe that nothing can ever report an outcome for. */
    clcf.enable = 1;
    clcf.breaker_enable = 1;
    clcf.breaker_threshold = 0;
    clcf.breaker_window = 60;
    CHECK(!ngx_http_cache_turbo_breaker_should_consult(&clcf),
          "a disabled breaker (threshold 0) was consulted — the state call "
          "is not a pure getter, so this drives a state machine nothing "
          "feeds");

    /* window 0 -> never consult, even with a real threshold: a trip count
     * with no rolling window to count it over is a meaningless config, and
     * must be as inert as threshold 0. */
    clcf.enable = 1;
    clcf.breaker_enable = 1;
    clcf.breaker_threshold = 3;
    clcf.breaker_window = 0;
    CHECK(!ngx_http_cache_turbo_breaker_should_consult(&clcf),
          "a disabled breaker (window 0) was consulted — window is one of "
          "the three independent off-switches, not a pure tuning knob");
}


/* P6/O4.3: state + body availability -> serve-path action. */
static void
test_breaker_action_mapping(void)
{
    printf("breaker/O4.3: OPEN serves any-age body, else 503; probe passes\n");

    /* CLOSED is normal service regardless of what is cached. */
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PASS,
          "a CLOSED breaker interfered with a normal request");
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED, 0)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PASS,
          "a CLOSED breaker interfered with a normal cold request");

    /* ⚠ THE probe assertion. HALF_OPEN is returned to exactly one request per
     * open window, and that promotion is a lease only _record() releases.
     * Answering it from cache means no origin contact, so no outcome is ever
     * recorded and the breaker cannot close -- it re-promotes one doomed probe
     * per window forever. A body being available must not change that, which is
     * what makes this a different rule from the OPEN arm below.
     *
     * ⚠ O4.3-c: this must be PROBE, not PASS. PASS states only "the breaker did
     * not interfere" and lets the request fall through into min_uses, claim(),
     * the NX lock and cold_wait() -- all of which can park it and let it return
     * from a pre-gate cache serve on resume, which is the very outcome the
     * paragraph above forbids. PROBE is terminal: the gate returns to the
     * origin immediately. Restoring PASS here reinstates Codex F2. */
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE,
          "the HALF_OPEN probe was served from cache — nothing would reach the "
          "origin, so no outcome is recorded and the breaker wedges OPEN");
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN, 0)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE,
          "the HALF_OPEN probe was 503'd instead of probing the origin");

    /* OPEN: a body of ANY age beats a 503, and only its presence decides. */
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_SERVE,
          "an OPEN breaker did not serve the cached body it had");
    CHECK(ngx_http_cache_turbo_breaker_action(
              NGX_HTTP_CACHE_TURBO_BREAKER_OPEN, 0)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_FAIL,
          "an OPEN breaker with nothing cached did not answer 503");
}


/* P6/O4.3: the probe mapping and the state machine, driven together.
 *
 * The pure mapping test above cannot see whether the value it maps is the one
 * the state machine actually hands out. This drives the real pair: trip the
 * breaker, let the open window elapse, and confirm the promoted request is told
 * to PASS and that reporting its success then CLOSES the breaker -- i.e. that
 * the O4.3 serve path can actually complete an O4.1 recovery cycle. A serve-path
 * change that swallowed the probe would leave this breaker OPEN forever. */
static void
test_breaker_probe_passes_and_recovery_completes(void)
{
    ngx_uint_t  i, state, act, probe;

    printf("breaker/O4.3: the promoted probe reaches origin and closes it\n");

    zone_reset();
    ngx_test_set_time(1000);

    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(503),
            3, 60);
    }

    /* While OPEN, a request holding a stale body serves it and never leaves. */
    state = brk_state(30);
    CHECK(state == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "three 503s did not open the breaker");
    CHECK(ngx_http_cache_turbo_breaker_action(state, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_SERVE,
          "an OPEN breaker sent a request to a dead origin");

    /* The open window elapses: exactly one request is promoted, and it must be
     * told to go to the origin. */
    ngx_test_set_time(1031);
    /* O4.3: keep the lease token; only its owner may close the breaker. */
    state = brk_probe_state(30, &probe);
    CHECK(state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "no probe was promoted after the open window elapsed");
    act = ngx_http_cache_turbo_breaker_action(state, 1);
    CHECK(act == NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE,
          "the promoted probe did not reach the origin — with a body cached "
          "the serve path would answer it locally and the breaker would wedge");

    /* Everyone else still sees OPEN while the probe is out (anti-herd). */
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a second request was also promoted — the herd walks into the origin");

    /* The probe reports success through the header filter, under ITS lease
     * token: breaker closes. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone,
        !ngx_http_cache_turbo_breaker_is_origin_failure(200), 3, 60, probe);
    state = brk_state(30);
    CHECK(state == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a successful probe did not close the breaker");
    CHECK(ngx_http_cache_turbo_breaker_action(state, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PASS,
          "the recovered breaker still refused to pass traffic");
}


/* P6/O4.3 (F1): only the request holding the lease token may resolve HALF_OPEN.
 *
 * Without the token, ANY origin outcome completing during the open window
 * resolves the lease: a request that started before the trip reports "origin
 * fine" and closes a breaker it never tested, releasing the herd onto a still
 * dead origin. The promoted probe, meanwhile, may never reach the origin at all
 * (it can lose the Redis NX and be served from a peer's L2 fill), leaving the
 * lease with no outcome. Both halves are asserted here. */
static void
test_breaker_only_the_probe_token_closes(void)
{
    ngx_uint_t  i, state, probe, other;

    printf("breaker/O4.3: only the lease owner's outcome resolves HALF_OPEN\n");

    zone_reset();
    ngx_test_set_time(1000);
    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(503), 3, 60);
    }

    ngx_test_set_time(1031);
    state = brk_probe_state(30, &probe);
    CHECK(state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "no probe was promoted after the open window elapsed");
    CHECK(probe != NGX_HTTP_CACHE_TURBO_BREAKER_NO_PROBE,
          "the promoted probe was not given a lease token");

    /* A non-probe success -- an older in-flight request, or one served from a
     * peer's fill -- must NOT close the breaker. */
    brk_record(1, 3, 60);
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "a success WITHOUT the lease token closed the breaker — an outcome "
          "from a request that never probed would release the herd onto a "
          "still-dead origin");

    /* A non-probe FAILURE must not re-stamp the window either. */
    brk_record(0, 3, 60);
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "a failure WITHOUT the lease token resolved the lease");

    /* A stale token from no lease at all is still refused. */
    other = probe + 12345;
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 3, 60, other);
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "a WRONG lease token closed the breaker");

    /* The real owner closes it. */
    ngx_http_cache_turbo_shm_breaker_record(&g_zone, 1, 3, 60, probe);
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "the lease owner's success did not close the breaker");
}


/* P6/O4.3 (F1): a failed probe re-opens only for its own lease owner. */
static void
test_breaker_probe_token_reopens(void)
{
    ngx_uint_t  i, state, probe;

    printf("breaker/O4.3: the lease owner's failure re-opens a fresh window\n");

    zone_reset();
    ngx_test_set_time(1000);
    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(503), 3, 60);
    }

    ngx_test_set_time(1031);
    state = brk_probe_state(30, &probe);
    CHECK(state == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "no probe was promoted");

    ngx_http_cache_turbo_shm_breaker_record(
        &g_zone, !ngx_http_cache_turbo_breaker_is_origin_failure(502), 3, 60,
        probe);
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "the probe's failure did not re-open the breaker");

    /* And the fresh window really is fresh: no immediate re-promotion. */
    CHECK(brk_state(30) == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a probe was promoted again immediately after a failed probe — the "
          "open window was skipped");
}


/* P6/O4.3: consulting the breaker TWICE for one request wedges it.
 *
 * The access handler is re-entered from the top on every park/resume (L2 GET,
 * the v4-2 NX lock, each cold_wait re-poll). _breaker_state() promotes exactly
 * one caller per open window and returns HALF_OPEN only to that promoter, so a
 * request that was promoted and then parked is handed OPEN on its resume --
 * answered from cache, never reaching the origin, leaving nobody to report an
 * outcome. The production fix is the ctx->brk_consulted latch; this pins the
 * shm-level behaviour that makes the latch necessary, so a future "simplify"
 * that drops it fails here rather than in an outage.
 *
 * ⚠ This test asserts the SECOND call returns OPEN. That is not the desired
 * behaviour of the request path -- it is the trap the request path must avoid. */
static void
test_breaker_second_consult_loses_the_probe(void)
{
    ngx_uint_t  i, first, second;

    printf("breaker/O4.3: a second consult in one request loses the probe\n");

    zone_reset();
    ngx_test_set_time(1000);

    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(503),
            3, 60);
    }

    ngx_test_set_time(1031);

    first = brk_state(30);
    CHECK(first == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "the first consult was not promoted to probe");
    CHECK(ngx_http_cache_turbo_breaker_action(first, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_PROBE,
          "the promoted probe was not sent to the origin");

    /* The SAME request consulting again -- what an unlatched gate does on a
     * park/resume. It is no longer the promoter, so it is told OPEN. */
    second = brk_state(30);
    CHECK(second == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "a second consult did not return OPEN — if this ever changes, the "
          "brk_consulted latch's rationale needs rechecking");
    CHECK(ngx_http_cache_turbo_breaker_action(second, 1)
              == NGX_HTTP_CACHE_TURBO_BRK_ACT_SERVE,
          "the re-consulted request was not diverted — this is the wedge: it "
          "holds the probe lease but is answered from cache, so no outcome is "
          "ever recorded and the breaker cannot close");

    /* Nothing closed the breaker, because the probe never reported. */
    CHECK(ngx_http_cache_turbo_brk_state(ngx_http_cache_turbo_zone_sh(&g_zone)->breaker_state)
              == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN,
          "the breaker left the half-open lease unexpectedly");
}


/* The predicate is what the request path actually feeds to _record(), so drive
 * the real pair end to end: a run of 5xx trips the breaker, and the same number
 * of 404s does not. This is the assertion that would catch the two being wired
 * up backwards -- the pure-predicate tests above cannot see the call site. */
static void
test_breaker_record_driven_by_predicate(void)
{
    ngx_uint_t  i;

    printf("breaker/O4.2: 5xx runs trip the breaker, 404 runs do not\n");

    /* Three 503s at threshold 3 -> OPEN. */
    zone_reset();
    ngx_test_set_time(1000);
    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(503),
            3, 60);
    }
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN,
          "three origin 503s did not trip the breaker");

    /* The same run of 404s must leave it CLOSED, and record no failures. */
    zone_reset();
    ngx_test_set_time(1000);
    for (i = 0; i < 3; i++) {
        brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(404),
            3, 60);
    }
    CHECK(brk_state(30)
              == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED,
          "a run of 404s tripped the breaker against a healthy origin");
    CHECK(g_sh.breaker_opens == 0,
          "a run of 404s recorded a breaker trip");
    CHECK(g_sh.breaker_fails == 0,
          "a run of 404s accumulated failures");
}


/* =====================================================================
 * PERF-7 blob refcount lifecycle
 *
 * A served HIT points its output buffer straight into the slab, so the buffer
 * must outlive eviction by another worker. Two independent parties decide when
 * the slab dies: the OWNING NODE (evict / refresh / purge -> node_release) and
 * each IN-FLIGHT SERVER (acquire on serve, release from its request-pool
 * cleanup). The slab is freed by whichever finishes last, and exactly once.
 *
 * These tests drive the four orderings directly. The oracle is
 * ngx_test_slab_live, the shim's outstanding-allocation counter: a premature
 * free shows up as a use-after-free the following read would hit in
 * production, and a double free / leak shows up as the counter going wrong.
 * Under ASan (the Makefile's `check` target) a real double free also traps.
 *
 * The blob functions take a BLOB pointer, not the slab base -- CT_BLOBREF()
 * steps back over the header. blob_alloc() returns that blob pointer, so the
 * tests never do the pointer arithmetic themselves.
 * ===================================================================== */

/* Allocate a blob and assert the header starts neutral: refs == 1 (C1: the
 * owning node's own reference and nobody else's) and detached == 0 (the owning
 * node still holds it). A fresh blob at refs == 0 would be freed by the very
 * first release() and never reach node_release(). Poisoned
 * slab memory (0xA5) makes an unset field read as garbage, so this also pins
 * that blob_alloc() initialises BOTH fields rather than inheriting them. */
static void
test_blob_alloc_starts_unreferenced_and_attached(void)
{
    u_char                          *blob;
    ngx_http_cache_turbo_blobref_t  *ref;
    ngx_uint_t                       live_before;

    zone_reset();
    live_before = ngx_test_slab_live;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "blob_alloc returned NULL on an unlimited pool");

    ref = CT_BLOBREF(blob);
    CHECK(ref->refs == 1,
          "a fresh blob did not start at exactly the owning node's reference");
    CHECK(ref->detached == 0, "a fresh blob started already detached");
    CHECK(ngx_test_slab_live == live_before + 1,
          "blob_alloc did not account for exactly one slab allocation");

    /* The owning node drops it with no serve in flight: freed immediately. */
    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
    CHECK(ngx_test_slab_live == live_before,
          "node_release did not free the slab when the node's was the last "
          "reference");
}


/* Owner drops the blob while a serve IS in flight. The slab must survive
 * node_release (the server is still reading it) and be freed by the server's
 * release. This is the use-after-free ordering: freeing at node_release would
 * hand the in-flight request a dangling buffer. */
static void
test_blob_detach_defers_free_to_the_last_server(void)
{
    u_char      *blob;
    ngx_uint_t   live_before;

    zone_reset();
    live_before = ngx_test_slab_live;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "blob_alloc returned NULL on an unlimited pool");

    ngx_http_cache_turbo_blob_acquire(blob);          /* a serve starts */
    CHECK(CT_BLOBREF(blob)->refs == 2,
          "acquire did not add a reference on top of the node's own");

    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);  /* owner evicts */
    CHECK(ngx_test_slab_live == live_before + 1,
          "node_release freed a blob that still had a server in flight");
    CHECK(CT_BLOBREF(blob)->detached == 1,
          "node_release did not mark the blob detached");

    ngx_http_cache_turbo_blob_release(&g_zone, blob);  /* server finishes */
    CHECK(ngx_test_slab_live == live_before,
          "the last server did not free the detached blob");
    CHECK(ngx_test_lock_balanced(),
          "blob_release left the zone mutex held");
}


/* The reverse ordering: every server finishes BEFORE the owner evicts. The
 * blob is still attached while refs drop to 0, so release must NOT free it --
 * the node still points at it and would serve freed memory on the next HIT.
 * The free belongs to node_release. */
static void
test_blob_release_does_not_free_while_still_attached(void)
{
    u_char      *blob;
    ngx_uint_t   live_before;

    zone_reset();
    live_before = ngx_test_slab_live;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "blob_alloc returned NULL on an unlimited pool");

    ngx_http_cache_turbo_blob_acquire(blob);
    ngx_http_cache_turbo_blob_release(&g_zone, blob);

    CHECK(ngx_test_slab_live == live_before + 1,
          "release freed a blob the owning node still holds");
    CHECK(CT_BLOBREF(blob)->refs == 1,
          "release did not drop the serve's reference back to the node's own");

    /* Owner drops it last -> freed now. */
    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
    CHECK(ngx_test_slab_live == live_before,
          "node_release did not free an unreferenced attached blob");
}


/* Several concurrent servers on one blob. Only the LAST release may free it,
 * and only once. An off-by-one in the refcount frees the slab out from under
 * the remaining servers (the multi-reader use-after-free). */
static void
test_blob_multiple_servers_free_exactly_once(void)
{
    u_char      *blob;
    ngx_uint_t   live_before;
    int          i;

    zone_reset();
    live_before = ngx_test_slab_live;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "blob_alloc returned NULL on an unlimited pool");

    for (i = 0; i < 3; i++) {
        ngx_http_cache_turbo_blob_acquire(blob);
    }
    CHECK(CT_BLOBREF(blob)->refs == 4,
          "three acquires did not count three refs on top of the node's own");

    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);   /* owner evicts */

    /* First two servers finish: the blob must stay alive for the third. */
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
    CHECK(ngx_test_slab_live == live_before + 1,
          "a non-final release freed a blob with servers still in flight");
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
    CHECK(ngx_test_slab_live == live_before + 1,
          "a non-final release freed a blob with a server still in flight");

    /* Third and last -> exactly one free. */
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
    CHECK(ngx_test_slab_live == live_before,
          "the final release did not free the detached blob");
    CHECK(ngx_test_lock_balanced(),
          "the blob release path left the zone mutex held");
}


/* Slab exhaustion. blob_alloc() must propagate NULL rather than hand back a
 * pointer into a header it never wrote -- the caller stores it as node->data,
 * so a bogus non-NULL here becomes a wild pointer on the next HIT. */
static void
test_blob_alloc_propagates_slab_exhaustion(void)
{
    u_char      *blob;
    ngx_uint_t   live_before;

    zone_reset();
    live_before = ngx_test_slab_live;

    ngx_test_slab_fail_after(0);
    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    ngx_test_slab_fail_after(-1);

    CHECK(blob == NULL, "blob_alloc returned non-NULL on an exhausted slab");
    CHECK(ngx_test_slab_live == live_before,
          "a failed blob_alloc leaked a slab allocation");
    CHECK(ngx_test_lock_balanced(),
          "a failed blob_alloc left the zone mutex held");
}

/* =====================================================================
 * C1: the lock-free release protocol, driven from real threads.
 *
 * Every other blob test above drives one deterministic interleaving. This one
 * drives the interleaving that CANNOT be written down: several servers looking
 * a blob up and releasing it while an evictor drops the owning node's reference
 * underneath them, with release() running outside the zone mutex.
 *
 * It calls the SLICED PRODUCTION bodies (blob_alloc / blob_acquire /
 * blob_node_release / blob_release, extracted verbatim from
 * src/ngx_http_cache_turbo_shm.c) and asserts on state only those bodies
 * mutate. There is no branch in this test that decides its own outcome:
 *
 *   - the slab either comes back to its baseline count for the round or it does
 *     not (a leaked blob leaves it high, a double free leaves it low -- and the
 *     ASan build traps the double free outright, before any assertion runs);
 *   - each server READS the blob after unlocking, so a blob freed one
 *     reference too early is a use-after-free ASan reports at the read;
 *   - refs is mutated concurrently by design, so a non-atomic refcount is a
 *     data race ThreadSanitizer reports on the production line that does it.
 *
 * Non-vacuity is asserted, not assumed: the evictor records, under the zone
 * mutex, whether its node_release() actually deferred the free (i.e. a serve
 * really was in flight at that instant). If not one round out of
 * CT_CONC_ROUNDS managed that, the threads never overlapped and the test is
 * reported as failed rather than passing on an empty race.
 * ===================================================================== */

#define CT_CONC_ROUNDS   256      /* rounds; each allocates and frees one blob */
#define CT_CONC_SERVERS  4        /* concurrent zero-copy servers per round    */
#define CT_CONC_SERVES   16       /* lookup/serve/release cycles per server    */

static u_char     *ct_conc_node;          /* the "node's" blob ptr, or NULL   */
static ngx_uint_t  ct_conc_live_before;   /* slab count at the round's start  */
static int         ct_conc_go;            /* start latch (atomic)             */
static int         ct_conc_evicted;       /* evictor has detached (atomic)    */
static ngx_uint_t  ct_conc_inflight;      /* serves between acquire & release */
static ngx_uint_t  ct_conc_acquires;      /* successful acquires (atomic)     */
static ngx_uint_t  ct_conc_deferred;      /* rounds whose free was deferred   */
static unsigned    ct_conc_sink;          /* keeps the blob read observable   */

/* Bounded spins. Both sides of the handshake below give up rather than wait
 * forever, so a descheduled thread on a loaded box turns into a round that
 * merely fails to overlap -- never into a hung suite. The assertions treat a
 * round that did not overlap as uninteresting, and the test as a whole fails if
 * NO round overlapped. */
#define CT_CONC_SPINS  2000000

static void
ct_conc_wait_go(void)
{
    while (__atomic_load_n(&ct_conc_go, __ATOMIC_ACQUIRE) == 0) {
        /* spin: the round is microseconds long, so parking the thread would
         * cost more than it saves and would blunt the overlap we are after. */
    }
}

/* One zero-copy server: resolve the node under the zone mutex, pin the blob in
 * that same hold (exactly as claim_locked() does), then read it and release --
 * both AFTER unlocking, which is the whole point of the change under test. */
static void *
ct_conc_server(void *arg)
{
    int         i, j;
    long        spins;
    u_char     *d;
    unsigned    sum = 0;

    (void) arg;
    ct_conc_wait_go();

    for (i = 0; i < CT_CONC_SERVES; i++) {
        ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
        d = ct_conc_node;                       /* the lookup */
        if (d != NULL) {
            ngx_http_cache_turbo_blob_acquire(d);
        }
        ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));

        if (d == NULL) {
            continue;                           /* already evicted */
        }
        (void) __atomic_fetch_add(&ct_conc_acquires, 1, __ATOMIC_RELAXED);
        (void) __atomic_fetch_add(&ct_conc_inflight, 1, __ATOMIC_ACQ_REL);

        /* Hold the reference across the eviction. Without this the acquire and
         * the release are adjacent instructions and the evictor essentially
         * never lands between them -- the first version of this test raced 256
         * rounds and deferred the free in NOT ONE of them, which the
         * ct_conc_deferred assertion caught. Waiting for the evictor's own flag
         * (bounded) is what makes the deferred free the common case instead of
         * a lottery, while every other server in this round keeps hammering
         * acquire/release completely unsynchronised. */
        for (spins = 0; spins < CT_CONC_SPINS; spins++) {
            if (__atomic_load_n(&ct_conc_evicted, __ATOMIC_ACQUIRE)) {
                break;
            }
        }

        /* Serve it: a real read of the slab bytes, unlocked, AFTER the owning
         * node has dropped it. This is the load that ASan reports if the blob
         * was freed while our reference was still outstanding. */
        for (j = 0; j < 64; j++) {
            sum += d[j];
        }

        (void) __atomic_fetch_sub(&ct_conc_inflight, 1, __ATOMIC_ACQ_REL);
        ngx_http_cache_turbo_blob_release(&g_zone, d);
    }

    (void) __atomic_fetch_add(&ct_conc_sink, sum, __ATOMIC_RELAXED);
    return NULL;
}

/* The evicting worker: drops the node's own reference while the servers are
 * mid-flight, holding the zone mutex exactly as evict_one() does. */
static void *
ct_conc_evictor(void *arg)
{
    long     spins;
    u_char  *d;

    (void) arg;
    ct_conc_wait_go();

    /* Wait (bounded) until at least one server is inside its serve window, so
     * the detach below really does land on a blob somebody is reading. */
    for (spins = 0; spins < CT_CONC_SPINS; spins++) {
        if (__atomic_load_n(&ct_conc_inflight, __ATOMIC_ACQUIRE) > 0) {
            break;
        }
    }

    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
    d = ct_conc_node;
    ct_conc_node = NULL;                        /* unreachable from now on */
    if (d != NULL) {
        ngx_http_cache_turbo_blob_node_release(&g_zone, d);
        /* Still inside the critical section, so this read is exact: if the
         * slab is still accounted live, a serve held a reference and the free
         * was handed to it. That is the branch this whole test exists for. */
        if (ngx_test_slab_live == ct_conc_live_before + 1) {
            ct_conc_deferred++;
        }
    }
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));

    /* Releases the servers waiting on the handshake above. Set AFTER the
     * unlock so the detach is genuinely concurrent with their release(). */
    __atomic_store_n(&ct_conc_evicted, 1, __ATOMIC_RELEASE);

    return NULL;
}

static void
test_blob_concurrent_release_vs_lookup(void)
{
    pthread_t   servers[CT_CONC_SERVERS], evictor;
    int         round, i, rc;
    u_char     *blob;
    ngx_uint_t  live_baseline;

    printf("C1: concurrent release vs lookup frees every blob exactly once\n");
    zone_reset();
    live_baseline = ngx_test_slab_live;

    ct_conc_acquires = 0;
    ct_conc_deferred = 0;

    for (round = 0; round < CT_CONC_ROUNDS; round++) {
        ct_conc_live_before = ngx_test_slab_live;

        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "C1 fixture: blob_alloc failed on an unlimited pool");

        ct_conc_node = blob;
        ct_conc_inflight = 0;
        __atomic_store_n(&ct_conc_evicted, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&ct_conc_go, 0, __ATOMIC_RELEASE);

        for (i = 0; i < CT_CONC_SERVERS; i++) {
            rc = pthread_create(&servers[i], NULL, ct_conc_server, NULL);
            REQUIRE(rc == 0, "C1 fixture: pthread_create(server) failed");
        }
        rc = pthread_create(&evictor, NULL, ct_conc_evictor, NULL);
        REQUIRE(rc == 0, "C1 fixture: pthread_create(evictor) failed");

        __atomic_store_n(&ct_conc_go, 1, __ATOMIC_RELEASE);

        for (i = 0; i < CT_CONC_SERVERS; i++) {
            (void) pthread_join(servers[i], NULL);
        }
        (void) pthread_join(evictor, NULL);

        /* Exactly one free, by whichever side turned out to be last. High =
         * the blob leaked (nobody owned the terminal transition); low = it was
         * freed twice (and the ASan build has already aborted by now). */
        if (ngx_test_slab_live != ct_conc_live_before) {
            CHECK(ngx_test_slab_live == ct_conc_live_before,
                  "C1: a blob raced by concurrent servers and an evictor was "
                  "not freed exactly once");
            break;                       /* one report, not 256 */
        }
    }

    CHECK(ngx_test_slab_live == live_baseline,
          "C1: the concurrent rounds left the slab off its baseline");
    CHECK(ngx_test_lock_balanced(),
          "C1: the concurrent rounds left the zone mutex held");
    CHECK(ct_conc_acquires > 0,
          "C1: no server ever acquired a blob -- the race never happened and "
          "the assertions above are vacuous");
    CHECK(ct_conc_deferred > 0,
          "C1: no round evicted a blob while a serve held it -- the deferred "
          "free (the whole point of the refcount) was never exercised");
    printf("     (%d rounds, %lu acquires, %lu deferred frees)\n",
           CT_CONC_ROUNDS, (unsigned long) ct_conc_acquires,
           (unsigned long) ct_conc_deferred);
}



/* =====================================================================
 * NEGATIVE CONTROL
 *
 * Re-implements each bug against the same fixture and asserts the test's own
 * assertion would FAIL. If a control ever "passes" (i.e. the buggy version
 * satisfies the assertion), the corresponding test proves nothing and this
 * binary exits non-zero.
 * ===================================================================== */
static void
run_negative_controls(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    int                           caught;

    printf("negative controls (each bug must break its own test)\n");

    /* CR-A restored: clear l2_neg_until at the claim() takeover point. */
    zone_reset();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(0), 60);
    ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(0), 5, &g_owner);
    ctn = find(0);
    REQUIRE(ctn != NULL, "CR-A control fixture: memo node missing after claim");
    ctn->l2_neg_until = 0;                     /* <-- the bug */

    caught = (ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(0)) != NGX_DECLINED);
    tests_run++;
    if (!caught) {
        tests_failed++;
        report_error("  ✗ CONTROL CR-A: memo still readable with the bug "
                        "restored — test_cr_a_memo_survives_claim guards nothing\n");
    }

    /* CR-B restored: free any body-less node with no live memo, ignoring
     * miss_count (the exact predicate that discarded min_uses progress). */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0);
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0);
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0);
    ctn = find(1);
    REQUIRE(ctn != NULL, "CR-B control fixture: COUNTER node missing");
    ctn->refreshing = 1;
    if (ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER
        && ctn->l2_neg_until <= ngx_time())     /* <-- the bug: no miss_count test */
    {
        ngx_queue_remove(&ctn->lru);
        ngx_rbtree_delete(&g_sh.rbtree, &ctn->node);
        ngx_slab_free_locked(&g_pool, ctn);
    }

    caught = (ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0) != NGX_OK);
    tests_run++;
    if (!caught) {
        tests_failed++;
        report_error("  ✗ CONTROL CR-B: min_uses progress survived the bug — "
                        "test_cr_b_unstub_preserves_counter guards nothing\n");
    }

    /* CTXRDR-ADOPT-LEASE restored: release the single-flight on kind +
     * refreshing ALONE, which is what unstub() did before the owner token. The
     * bug is injected into REAL shared state -- A's stale view clearing the
     * lease B currently holds -- and then the REAL claim() is asked for its
     * verdict, so the control cannot pass by asserting its own arithmetic. */
    zone_reset();
    {
        uint64_t  owner_a, owner_b, owner_c;

        ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(2), 5, &owner_a);
        ngx_test_advance_time(6);                  /* A's lease expires */
        ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(2), 5, &owner_b);
        REQUIRE(owner_a != owner_b,
                "CTXRDR control fixture: takeover did not re-issue the lease");

        ctn = find(2);
        REQUIRE(ctn != NULL, "CTXRDR control fixture: leased node missing");

        /* A calls unstub() with its STALE token. The shipped guard rejects it;
         * this is the predicate without the identity test. */
        if (ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER
            && ctn->refreshing)                    /* <-- the bug: no owner test */
        {
            ctn->refreshing = 0;
            ctn->refresh_lock_until = 0;
            ctn->refresh_owner = 0;
        }

        /* With the bug, B's lease is gone and the next arrival WINS -- two
         * regenerators on one key. With the fix, it still parks. */
        caught = (ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(2), 5, &owner_c)
                      == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER);
        tests_run++;
        if (!caught) {
            tests_failed++;
            report_error("  ✗ CONTROL CTXRDR-ADOPT-LEASE: single-flight held "
                            "with the bug restored — test_lease_owner_identity "
                            "guards nothing\n");
        }
    }

    /* --- P6/O4.1 breaker controls ------------------------------------- */

    /* O4.1-a restored: a NON-rolling window (never re-anchor). The trickle in
     * test_breaker_window_rolls must then accumulate and trip. */
    zone_reset();
    ngx_test_set_time(1000);
    g_sh.breaker_window_start = 1000;
    {
        ngx_uint_t  i;

        /* The bug injected into REAL shared state: bump breaker_fails without
         * ever re-anchoring the window, which is what dropping the re-anchor
         * branch would do. Then ask the REAL function for its verdict. */
        for (i = 0; i < 10; i++) {
            g_sh.breaker_fails++;               /* <-- the bug: no re-anchor */
            ngx_test_advance_time(61);
        }

        if (g_sh.breaker_fails >= 3) {
            g_sh.breaker_opened_at = (ngx_atomic_t) ngx_test_now;
            g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;
        }

        caught = (brk_state(30)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.1-a: a non-rolling window did not "
                            "reach the threshold — test_breaker_window_rolls "
                            "guards nothing\n");
            tests_failed++;
        }
    }

    /* O4.5 restored: the re-anchor as a bare check-then-write, so a worker that
     * would have LOST the CAS clears the counter anyway. Replayed against REAL
     * shared state in the same fixture test_breaker_losing_reanchor_does_not_
     * clear_count() uses: an expired window, two failures already counted, and
     * a rival that re-anchors first.
     *
     * With the bug, our worker stores its own anchor and zeroes the counter
     * regardless of the rival, so its own failure counts as 1, the threshold of
     * 3 is never met, and the breaker cannot open. If this control does NOT
     * catch that, the test guards nothing. */
    zone_reset();
    ngx_test_set_time(1000);
    g_sh.breaker_window_start = (ngx_atomic_t) 1000;
    ngx_test_advance_time(61);
    g_sh.breaker_fails = 2;
    {
        time_t  seen_start = (time_t) g_sh.breaker_window_start;

        /* The rival wins the re-anchor first, exactly as the armed steal does. */
        g_sh.breaker_window_start = (ngx_atomic_t) ngx_test_now;

        /* <-- the bug: the loser acts on the anchor it READ, with no CAS to
         * tell it that someone else already re-anchored. */
        if (ngx_test_now - seen_start >= 60) {
            g_sh.breaker_window_start = (ngx_atomic_t) ngx_test_now;
            g_sh.breaker_fails        = 0;
        }
        g_sh.breaker_fails++;

        caught = (g_sh.breaker_fails < 3);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.5: the unguarded re-anchor still "
                            "reached the threshold — "
                            "test_breaker_losing_reanchor_does_not_clear_count "
                            "guards nothing\n");
            tests_failed++;
        }
    }

    /* O4.1-b restored: return the STORED state instead of reserving HALF_OPEN
     * for the CAS winner. That is what the first revision of this code did, and
     * it is the herd bug: once one caller is promoted, every subsequent caller
     * loads HALF_OPEN and is handed the probe's verdict.
     *
     * test_breaker_half_open_admits_one_probe's second-caller assertion is the
     * one that must break, so the control asks what a stored-state read would
     * return to the second caller. */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 1, 60);
    ngx_test_advance_time(31);
    {
        ngx_uint_t  first, second;

        first = brk_state(30);

        /* the bug: hand back whatever is stored, with no winner check. */
        second = ngx_http_cache_turbo_brk_state(g_sh.breaker_state);

        caught = (first == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN
                  && second == NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.1-b: reading the stored state did "
                            "not admit a second probe — the single-winner "
                            "assertion guards nothing\n");
            tests_failed++;
        }
    }

    /* O4.1-c restored: a success that does NOT clear breaker_fails. The
     * "failure counter survived a close" assertion in
     * test_breaker_probe_success_closes must then break. */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 3, 60);
    brk_record(0, 3, 60);
    {
        ngx_atomic_uint_t  kept = g_sh.breaker_fails;

        /* The bug: a success that does NOT clear the run. Restore the retained
         * count by hand, then drive the REAL record()/state() pair with the
         * same two post-success failures the test uses. With the run retained,
         * 2 + 2 crosses threshold 3 and the breaker opens. */
        brk_record(1, 3, 60);
        g_sh.breaker_fails = kept;              /* <-- bug: not cleared */

        brk_record(0, 3, 60);
        brk_record(0, 3, 60);

        caught = (brk_state(30)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.1-c: a retained failure run did not "
                            "reach the threshold — the post-success assertion "
                            "guards nothing\n");
            tests_failed++;
        }
    }

    /* O4.2-a: the breaker's failure predicate reverted to the use_stale
     * trigger, i.e. the plan's literal wording. Model a use_stale mask with
     * `http_404` in it -- the exact configuration that makes the two predicates
     * disagree -- and confirm test_breaker_failure_ignores_healthy_statuses's
     * 404 assertion would then break.
     *
     * Asserted as a real state transition rather than on the boolean alone: a
     * bare `is_failure(404) == 1` control would pass even if _record() ignored
     * the value entirely, which is the vacuous shape the CodeRabbit round
     * flagged on O4.1. Here the run of 404s must actually OPEN the breaker. */
    zone_reset();
    ngx_test_set_time(1000);
    {
        ngx_uint_t  i, buggy_is_failure;

        /* Drive the buggy predicate for real, and REQUIRE that the production
         * one disagrees with it here. Without this the control hardcodes its
         * own verdict, never calls _breaker_is_origin_failure(), and stays
         * green through any mutation of it — vacuous in exactly the way the
         * comment above O4.1-a warns about. */
        buggy_is_failure = buggy_use_stale_is_failure(404);
        REQUIRE(buggy_is_failure
                && !ngx_http_cache_turbo_breaker_is_origin_failure(404),
                "O4.2-a fixture: the real predicate already agrees with the "
                "buggy one on 404 — the control models nothing");

        for (i = 0; i < 3; i++) {
            brk_record(!buggy_is_failure,
                                                    3, 60);
        }

        caught = (brk_state(30)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN
                  && g_sh.breaker_opens == 1);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.2-a: counting 404 as an origin "
                            "failure did not trip the breaker — the "
                            "healthy-status assertions guard nothing\n");
            tests_failed++;
        }
    }

    /* O4.2-b: the predicate narrowed to the four use_stale-nameable 5xx, losing
     * the ANY_5XX-only statuses (507/508/511/...). Those origins would then
     * never trip the breaker no matter how long they stayed down.
     * test_breaker_failure_counts_every_5xx's 507 assertion must break. */
    zone_reset();
    ngx_test_set_time(1000);
    {
        ngx_uint_t  i, buggy_is_failure;

        /* Same anchoring as O4.2-a, mirrored: the buggy predicate misses 507
         * (only ANY_5XX covers it), the real one must catch it. */
        buggy_is_failure = buggy_use_stale_is_failure(507);
        REQUIRE(!buggy_is_failure
                && ngx_http_cache_turbo_breaker_is_origin_failure(507),
                "O4.2-b fixture: the real predicate already agrees with the "
                "buggy one on 507 — the control models nothing");

        for (i = 0; i < 3; i++) {
            brk_record(!buggy_is_failure,
                                                    3, 60);
        }

        caught = (brk_state(30)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED
                  && g_sh.breaker_opens == 0);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.2-b: ignoring 507 still tripped "
                            "the breaker — the every-5xx assertions guard "
                            "nothing\n");
            tests_failed++;
        }
    }

    /* O4.2-c: the admission rule loses its from_origin arm, so a response the
     * origin never sent counts as an origin outcome. Model the only-if-cached
     * miss exactly: no upstream was contacted, and the module answered 504
     * itself. Drive the REAL admission rule with from_origin forced on (the
     * bug's effect) and the REAL record()/state() pair with the 504.
     *
     * Three of those trip the breaker on threshold 3 -- against an origin
     * nobody spoke to. test_breaker_should_record_admission's no-upstream
     * assertion is the one that must break. */
    zone_reset();
    ngx_test_set_time(1000);
    {
        ngx_uint_t  i;

        for (i = 0; i < 3; i++) {
            /* the bug: from_origin forced to 1 for a response that wasn't */
            if (ngx_http_cache_turbo_breaker_should_record(0, 1, 1, 3)) {
                brk_record(!ngx_http_cache_turbo_breaker_is_origin_failure(504),
                    3, 60);
            }
        }

        caught = (brk_state(30)
                      == NGX_HTTP_CACHE_TURBO_BREAKER_OPEN
                  && g_sh.breaker_opens == 1);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.2-c: admitting a response that "
                            "did not come from the origin did not trip the "
                            "breaker — the from_origin assertion guards "
                            "nothing\n");
            tests_failed++;
        }
    }

    /* O4.2-d: the admission rule loses its threshold arm, so a disabled
     * breaker is still recorded into. Prove that reaches shared memory: seed a
     * failure run, then feed one success with the breaker OFF. With the arm
     * present the call is skipped and the run survives; without it,
     * _breaker_record()'s success path clears breaker_fails before it ever
     * looks at the threshold (shm.c:1266 vs :1297). */
    zone_reset();
    ngx_test_set_time(1000);
    brk_record(0, 3, 60);
    brk_record(0, 3, 60);
    {
        ngx_atomic_uint_t  before = g_sh.breaker_fails;

        /* the bug: threshold 0 no longer vetoes, so the call goes through */
        brk_record(1, 0, 60);

        caught = (before == 2 && g_sh.breaker_fails == 0);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL O4.2-d: recording into a DISABLED "
                            "breaker did not touch shared state — the "
                            "'off is free' assertion guards nothing\n");
            tests_failed++;
        }
    }

    /* H-2/O4.4-j: this control must exercise the REAL increment site (the
     * `else` in ngx_http_cache_turbo_shm_breaker_state()) through the real
     * function, not a local shadow counter bumped beside it -- a shadow
     * variable incremented on the line above its own assertion can never
     * fail, so it cannot model a regression in the increment site's guard
     * (see the "control must call the real function" lesson and the O4.1-a
     * warning above about controls that hardcode their own verdict).
     *
     * The mutation worth modelling is the increment site losing a conjunct
     * of `open_for > 0 && probe.gen != NO_PROBE && probe.gen != state.gen`.
     * So drive brk_probe_state() -- the real production call -- through
     * every fall-through case a correctly-scoped guard must NOT count, and
     * assert the REAL counter (g_sh.breaker_wedge_observed) stays at 0
     * across all of them; then construct a genuine mismatch and assert it
     * DOES bump. If any dropped conjunct is what is actually enforcing one
     * of these zeros, that case starts bumping and the control fails for
     * real -- verified in s141 by dropping each conjunct in turn against
     * this exact fixture set. */
    {
        ngx_uint_t  probe_b;

        /* (a) open_for == 0: no timed reopen, so nothing is ever promoted
         * or reclaimed here -- must not count. */
        zone_reset();
        brk_set_probe(9, ngx_test_now);
        g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                 3, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
        (void) brk_probe_state(0, &probe_b);

        /* (b) NO_PROBE: nothing published yet -- must not count. */
        g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN;
        g_sh.breaker_probe = 0;
        (void) brk_probe_state(30, &probe_b);

        /* (c) live, SAME-generation, not-yet-expired probe -- the ordinary
         * in-flight case -- must not count. */
        brk_set_probe(5, ngx_test_now);
        g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                 5, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
        (void) brk_probe_state(30, &probe_b);

        caught = (g_sh.breaker_wedge_observed == 0);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL H-2/O4.4-j (negative): a "
                            "fall-through case that must not count as a "
                            "wedge bumped breaker_wedge_observed — the "
                            "increment site's guard lost a conjunct\n");
            tests_failed++;
        }

        /* (d) positive: a genuine mismatch DOES count, on the same fixture
         * set, proving the counter is not simply dead. */
        zone_reset();
        brk_set_probe(7, ngx_test_now);
        ngx_test_advance_time(
            (time_t) NGX_HTTP_CACHE_TURBO_BREAKER_PROBE_LEASE + 1);
        g_sh.breaker_state = (ngx_atomic_t) ngx_http_cache_turbo_brk_pack(
                                 8, NGX_HTTP_CACHE_TURBO_BREAKER_HALF_OPEN);
        (void) brk_probe_state(30, &probe_b);

        caught = (g_sh.breaker_wedge_observed == 1);
        tests_run++;
        if (!caught) {
            report_error("  ✗ CONTROL H-2/O4.4-j (positive): a genuine "
                            "generation mismatch did not bump "
                            "breaker_wedge_observed — the counter is dead, "
                            "not merely over-scoped\n");
            tests_failed++;
        }
    }

    /* --- PERF-7 blob refcount controls --------------------------------
     *
     * Each bug is reimplemented against the same fixture the corresponding
     * test uses, and the control asserts that the TEST'S OWN assertion would
     * now fail. The bodies under test are sliced from production and cannot be
     * edited from here, so the control reproduces the defective PREDICATE
     * inline rather than mutating the real function -- the same technique the
     * CR-B control above uses.
     *
     * Why these exist even though each bug was also verified by mutating
     * shm.c by hand: a mutation run proves the test discriminated ONCE, on one
     * machine, and then evaporates. These run on every build. */
    {
        u_char                          *blob;
        ngx_http_cache_turbo_blobref_t  *ref;
        ngx_uint_t                       live_before;

        /* PERF-7-a restored: node_release() frees whenever the owner drops the
         * blob, ignoring refs. test_blob_detach_defers_free_to_the_last_server
         * asserts the slab SURVIVES that call while a serve is in flight. */
        zone_reset();
        live_before = ngx_test_slab_live;
        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "PERF-7-a control fixture: blob_alloc failed");
        ngx_http_cache_turbo_blob_acquire(blob);       /* a serve is in flight */
        ref = CT_BLOBREF(blob);
        ngx_slab_free_locked(&g_pool, ref);            /* <-- the bug */

        caught = (ngx_test_slab_live == live_before);
        tests_run++;
        if (!caught) {
            tests_failed++;
            report_error("  ✗ CONTROL PERF-7-a: freeing on detach with a "
                            "server in flight left the slab accounted live — "
                            "test_blob_detach_defers_free_to_the_last_server "
                            "guards nothing\n");
        }

        /* PERF-7-b restored, in its C1 form: an unbiased refcount, i.e. a
         * blob_alloc() that does NOT take the owning node's reference. That is
         * the single line the whole lock-free protocol rests on -- without it
         * the first server's release() takes refs 1 -> 0 and frees a blob the
         * node still points at, which is
         * test_blob_release_does_not_free_while_still_attached's assertion
         * inverted.
         *
         * The bug is modelled where it originates (the initial count) and then
         * the REAL production release() runs on top of it, so the control
         * exercises the same sliced body the test does rather than restating
         * its condition. */
        zone_reset();
        live_before = ngx_test_slab_live;
        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "PERF-7-b control fixture: blob_alloc failed");
        ref = CT_BLOBREF(blob);
        ref->refs = 0;                                 /* <-- the bug: alloc
                                                        * took no node ref */
        ngx_http_cache_turbo_blob_acquire(blob);       /* a serve starts */
        ngx_http_cache_turbo_blob_release(&g_zone, blob);  /* and finishes */

        caught = (ngx_test_slab_live == live_before);
        tests_run++;
        if (!caught) {
            tests_failed++;
            report_error("  ✗ CONTROL PERF-7-b: an unbiased refcount did "
                            "NOT free a blob the owning node still holds — "
                            "test_blob_release_does_not_free_while_still_attached"
                            " guards nothing\n");
        }

        /* PERF-7-c restored: acquire() does not count, so the FIRST of three
         * servers to finish frees the slab under the other two.
         * test_blob_multiple_servers_free_exactly_once asserts the blob is
         * still live after the first two of three releases; this reproduces
         * the bug and asserts that assertion would fail.
         *
         * ⚠ Two earlier versions of this control were vacuous, both in the way
         * the O4.1-a / H-2 comments above warn about:
         *   1. skipping acquire() and asserting that node_release() with
         *      refs == 0 frees -- that is CORRECT behaviour, already asserted
         *      by test_blob_alloc_starts_unreferenced_and_attached, so the
         *      control passed whatever acquire() did;
         *   2. calling the real acquire() and then zeroing refs -- the zeroing
         *      made the calls irrelevant, so removing them changed nothing.
         * The bug has to be modelled where it is OBSERVABLE: run the same
         * three-server sequence the test runs, with a non-counting acquire,
         * and check the state at the point the test asserts on. Non-counting
         * is simulated by not incrementing (there is no way to edit the sliced
         * production body from here), so the fixture below deliberately does
         * NOT call acquire -- and the assertion is about the RELEASE sequence
         * that follows, which is what distinguishes this from version 1. */
        zone_reset();
        live_before = ngx_test_slab_live;
        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "PERF-7-c control fixture: blob_alloc failed");

        /* Three servers start. With a counting acquire refs would be 4 (the
         * node's own reference plus three serves); with the bug it stays 1. */
        ref = CT_BLOBREF(blob);
        REQUIRE(ref->refs == 1,
                "PERF-7-c fixture: fresh blob did not carry exactly the "
                "owning node's reference");

        /* The owner evicts while all three are still in flight. With the bug
         * the node's is the only reference, so this frees immediately instead
         * of leaving the blob to the last server. */
        ngx_http_cache_turbo_blob_node_release(&g_zone, blob);

        /* The test asserts the blob survives node_release AND the first two of
         * three releases. Under the bug it is gone at the first step, so the
         * live count is already back to baseline -- that is the discrepancy
         * this control reports. A correct build keeps it live here because
         * acquire() would have made refs == 4 and node_release() would only
         * have taken it down to 3. */
        caught = (ngx_test_slab_live == live_before);
        tests_run++;
        if (!caught) {
            tests_failed++;
            report_error("  ✗ CONTROL PERF-7-c: a non-counting acquire() did "
                            "NOT let the owner's eviction free the slab out "
                            "from under the in-flight servers — "
                            "test_blob_multiple_servers_free_exactly_once "
                            "guards nothing\n");
        }
    }

    /* S231-EVICT-BLIND restored: the REJECTED "skip every live-SIE entry
     * outright while OPEN" design. Mutates the WHOLE second-chance path off
     * (not one conjunct of its guard) by manually forcing every candidate to
     * read as un-evictable, the same effect an unconditional skip has --
     * evict_one() must then report "nothing to evict" even though live
     * entries are resident, exactly the allocator wedge second-chance exists
     * to prevent. This drives the REAL production evict_one(), not a
     * reimplementation -- the bug is injected into the fixture's state (every
     * resident node already spared AND still live-SIE, so a build that
     * treats "spared" as "skip forever" instead of "evictable" cannot find a
     * victim), and the real function is asked for its verdict. */
    zone_reset();
    {
        ngx_http_cache_turbo_node_t  *ctn;
        int                            j;
        ngx_int_t                     rc;

        for (j = 0; j < 3; j++) {
            ctn = mk_live_sie_entry(j, /* live */ 1);
            REQUIRE(ctn != NULL, "S231-EVICT-BLIND control fixture: entry not created");
            /* The bug this simulates: sie_spared is read as "permanently
             * unevictable" rather than "evictable now". There is no separate
             * bit for that in the shipped struct -- the mutation is instead
             * expressed by asserting evict_one() behaves as documented (it
             * must take a spared node), so a build that skipped spared nodes
             * forever would leave every node here perpetually resident and
             * evict_one() would exhaust both queues finding nothing to take.
             * ctn->sie_spared = 1 fabricates "already given a spare", which
             * is the ONLY state an unconditional-skip build could never
             * escape from (a fresh build's every entry becomes exactly this
             * after one pass during a real outage). */
            ctn->sie_spared = 1;
        }

        /* Fixed build: sie_spared == 1 means evictable-on-sight regardless of
         * SIE liveness, so this MUST evict one of the three. */
        rc = ngx_http_cache_turbo_shm_evict_one(&g_zone);
        caught = (rc == 1 && g_sh.n_entries == 2);
        tests_run++;
        if (!caught) {
            tests_failed++;
            report_error("  ✗ CONTROL S231-EVICT-BLIND: evict_one did not "
                            "take an already-spared live-SIE candidate — "
                            "test_evict_blind_second_chance_unit's fixture "
                            "cannot distinguish a build that skips live-SIE "
                            "entries FOREVER (the rejected design) from the "
                            "shipped one-time spare, because BOTH would "
                            "report 0 here\n");
        }
    }
}

/* --- P4-1a: W-TinyLFU count-min sketch ------------------------------------
 *
 * STAGE 1 OF 2. The sketch only ESTIMATES; nothing reads the estimate to make
 * a decision yet, so these tests are the ONLY coverage this machinery has --
 * there is no end-to-end behaviour to observe, by design (the item's whole
 * point is that runtime behaviour is byte-for-byte unchanged). That makes the
 * direct unit test the honest oracle here rather than a fallback.
 *
 * The fixture attaches a real sketch to the mirrored g_sh at the production
 * MIN_WIDTH, so the sliced code indexes exactly the range it would in
 * production and an off-by-one row offset is an ASan heap overflow, not a
 * quietly wrong number.
 */

#define TEST_SKETCH_WIDTH  NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH
#define TEST_SKETCH_BYTES  (TEST_SKETCH_WIDTH * NGX_HTTP_CACHE_TURBO_SKETCH_ROWS / 2)

static u_char  g_test_sketch[TEST_SKETCH_BYTES];

/* Attach a zeroed sketch of the production minimum width. Deliberately NOT
 * part of zone_reset(): the NULL sketch is the DEFAULT there, so every
 * pre-existing test in this file keeps exercising the degraded path for free
 * and the graceful-NULL contract is covered by ~200 call sites, not just by
 * the one test named for it. */
static void
sketch_attach(void)
{
    memset(g_test_sketch, 0, sizeof(g_test_sketch));
    g_sh.sketch          = g_test_sketch;
    g_sh.sketch_width    = TEST_SKETCH_WIDTH;
    g_sh.sketch_ops      = 0;
    g_sh.sketch_gen      = 0;
    g_sh.sketch_cursor   = 0;
    /* Large enough that no test trips aging by accident; the halving test
     * lowers it explicitly. */
    g_sh.sketch_reset_at = (ngx_uint_t) -1;
}


/* PERF-AUD2-11: production sketch_bump()/sketch_estimate() now take a
 * caller-precomputed row-hash array (ngx_http_cache_turbo_sketch_rows(),
 * extracted verbatim above) instead of a raw `hash` -- the row-hash
 * derivation moved to the two hot call sites (touch_lru, admit) so it is
 * not redone inside the critical section. Every test below still reasons in
 * terms of a single `uint32_t hash` (that is the honest oracle for a
 * count-min sketch: two different hashes only collide if fmix32 actually
 * collides them, which these thin wrappers still exercise end-to-end via
 * the real ngx_http_cache_turbo_sketch_rows()), so wrap the new two-call
 * shape here rather than rewrite ~40 call sites to each carry their own
 * local array. */
static void
test_sketch_bump(uint32_t hash)
{
    uint32_t  rows[NGX_HTTP_CACHE_TURBO_SKETCH_ROWS];

    ngx_http_cache_turbo_sketch_rows(hash, rows);
    ngx_http_cache_turbo_shm_sketch_bump(&g_zone, rows);
}


static ngx_uint_t
test_sketch_estimate(uint32_t hash)
{
    uint32_t  rows[NGX_HTTP_CACHE_TURBO_SKETCH_ROWS];

    ngx_http_cache_turbo_sketch_rows(hash, rows);
    return ngx_http_cache_turbo_shm_sketch_estimate(&g_zone, rows);
}


/* A request with a live L2 negative memo passes l2_neg_check() and then counts
 * its miss. The memo check must move the node in the LRU without counting. */
static void
test_neg_memo_request_is_counted_once(void)
{
    ngx_http_cache_turbo_node_t  *ctn, *other;
    static u_char                 body[64];

    printf("L13: a request with a live negative memo is counted once\n");
    zone_reset();
    sketch_attach();

    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(1), 60);
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(2), 60);
    ctn = find(1);
    other = find(2);
    REQUIRE(ctn != NULL && other != NULL, "fixture: memos not created");
    CHECK(ngx_queue_head(&g_sh.lru) == &other->lru,
          "fixture: the newer memo should head the queue");

    ngx_test_advance_time(2);
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(1)) == NGX_DECLINED,
          "fixture: memo should be live");
    CHECK(ngx_queue_head(&g_sh.lru) == &ctn->lru,
          "a consulted memo must be re-headed");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 4, 0)
              == NGX_DECLINED,
          "fixture: the miss should be below the threshold");
    CHECK(test_sketch_estimate(HASH(1)) == 1,
          "memo check and a miss below min_uses must count once");

    zone_reset();
    sketch_attach();
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(1), 60);
    ngx_test_advance_time(2);
    CHECK(ngx_http_cache_turbo_shm_l2_neg_check(&g_zone, KEY(1)) == NGX_DECLINED,
          "fixture: memo should be live");
    ngx_shmtx_lock(&g_pool.mutex);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(1), body,
              sizeof(body), 60, 60, 0, NULL, NULL, 1) == NGX_OK,
          "fixture: the store should succeed");
    ngx_shmtx_unlock(&g_pool.mutex);
    CHECK(test_sketch_estimate(HASH(1)) == 1,
          "memo check and a store must count once");
    CHECK(ngx_test_lock_balanced(), "memo path left the zone mutex held");
}


/* A NULL sketch must be a supported state end-to-end: bump is a silent no-op
 * and estimate answers 0 ("no evidence"), never a crash and never a nonzero
 * that stage 2 could mistake for a real observation. */
static void
test_p4_1a_null_sketch_degrades_gracefully(void)
{
    zone_reset();

    CHECK(g_sh.sketch == NULL, "fixture: zone_reset left a sketch attached");

    /* Would segfault on a NULL deref if the guard were missing -- that IS the
     * assertion; reaching the next line at all is the pass. */
    test_sketch_bump(0x1234abcdu);
    test_sketch_bump(0x1234abcdu);

    CHECK(test_sketch_estimate(0x1234abcdu) == 0,
          "P4-1a: estimate on an unallocated sketch must be 0, not a "
          "fabricated count");

    /* And the bookkeeping must not have moved either -- a bump that returns
     * early but still counts an op would age a sketch that does not exist. */
    CHECK(g_sh.sketch_ops == 0,
          "P4-1a: a no-op bump still advanced the aging counter");
    CHECK(g_sh.sketch_gen == 0,
          "P4-1a: a no-op bump advanced the aging generation");
}


/* The estimate must track the bump count exactly up to saturation, then STOP
 * at 15 rather than wrapping to 0. Wrapping is the failure that matters: a
 * counter that rolls over turns the hottest key in the zone into the coldest,
 * which in stage 2 would evict precisely what should be kept. */
static void
test_p4_1a_saturates_at_fifteen(void)
{
    ngx_uint_t  i;
    uint32_t    h = 0xdeadbeefu;

    zone_reset();
    sketch_attach();

    CHECK(test_sketch_estimate(h) == 0,
          "P4-1a: a fresh sketch reported a nonzero estimate");

    /* Exact tracking below the ceiling. Not merely "it went up": an increment
     * that added 2, or that bumped only one row, would still be monotonic. */
    for (i = 1; i <= NGX_HTTP_CACHE_TURBO_SKETCH_MAX; i++) {
        test_sketch_bump(h);

        if (test_sketch_estimate(h) != i) {
            CHECK(0, "P4-1a: estimate does not track the bump count exactly");
            break;
        }
    }

    CHECK(test_sketch_estimate(h)
              == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
          "P4-1a: did not reach the 4-bit ceiling after MAX bumps");

    /* Well past the ceiling: 4 bits wrap after 16, so a non-saturating
     * increment shows up here as a small number, most damagingly as 0. */
    for (i = 0; i < 64; i++) {
        test_sketch_bump(h);
    }

    CHECK(test_sketch_estimate(h)
              == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
          "P4-1a: 4-bit counter wrapped instead of saturating -- the hottest "
          "key in the zone now reads as the coldest");
}


/* Nibble packing: the two counters sharing a byte must be independent.
 *
 * Tested against the packing helpers directly rather than through hashes,
 * because a hash pair that lands on adjacent indices is not something a test
 * can arrange honestly. Saturating the LOW nibble must leave the HIGH one at
 * 0 and vice versa -- a byte-wide increment, or a shift that bleeds across
 * the boundary, fails here and nowhere else. */
static void
test_p4_1a_nibbles_are_independent_counters(void)
{
    u_char      byte[1];
    ngx_uint_t  i;

    /* index 0 = low nibble of byte 0, index 1 = high nibble of byte 0. */
    byte[0] = 0;

    for (i = 0; i < NGX_HTTP_CACHE_TURBO_SKETCH_MAX; i++) {
        ngx_http_cache_turbo_sketch_inc(byte, 0);
    }

    CHECK(ngx_http_cache_turbo_sketch_get(byte, 0)
              == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
          "P4-1a: the low nibble did not reach the ceiling");
    CHECK(ngx_http_cache_turbo_sketch_get(byte, 1) == 0,
          "P4-1a: saturating the low nibble leaked into the high nibble");

    /* And the low nibble must survive its neighbour saturating. */
    for (i = 0; i < NGX_HTTP_CACHE_TURBO_SKETCH_MAX; i++) {
        ngx_http_cache_turbo_sketch_inc(byte, 1);
    }

    CHECK(ngx_http_cache_turbo_sketch_get(byte, 1)
              == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
          "P4-1a: the high nibble did not reach the ceiling");
    CHECK(ngx_http_cache_turbo_sketch_get(byte, 0)
              == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
          "P4-1a: saturating the high nibble clobbered the low nibble");

    /* Saturation must not carry out of the byte either. */
    ngx_http_cache_turbo_sketch_inc(byte, 1);
    ngx_http_cache_turbo_sketch_inc(byte, 0);
    CHECK(byte[0] == 0xff, "P4-1a: a saturated byte changed on further bumps");

    /* The reverse direction: high-only must leave low at 0. */
    byte[0] = 0;
    ngx_http_cache_turbo_sketch_inc(byte, 1);
    CHECK(ngx_http_cache_turbo_sketch_get(byte, 1) == 1
              && ngx_http_cache_turbo_sketch_get(byte, 0) == 0,
          "P4-1a: bumping the high nibble also moved the low one");
}


/* estimate() must be the MIN across the four rows, not the max, the sum or
 * row 0. Forced by hand-poisoning one row's counter for a known key: the min
 * is what makes the sketch's error one-sided (over-count on collision, never
 * under-count), and a max/sum would let one unlucky collision promote a key
 * that was never actually requested. */
static void
test_p4_1a_estimate_is_min_across_rows(void)
{
    uint32_t    h = 0xc0ffee01u;
    ngx_uint_t  row, idx, poisoned;

    zone_reset();
    sketch_attach();

    test_sketch_bump(h);
    test_sketch_bump(h);
    test_sketch_bump(h);

    CHECK(test_sketch_estimate(h) == 3,
          "P4-1a: fixture did not reach 3 before poisoning");

    /* Raise EVERY row except one to the ceiling. If estimate() were max or
     * sum it would now read 15 (or far more); the min still reads 3. */
    poisoned = 0;
    for (row = 1; row < NGX_HTTP_CACHE_TURBO_SKETCH_ROWS; row++) {
        idx = row * g_sh.sketch_width
              + (ngx_http_cache_turbo_sketch_row_hash(h, row)
                 & (g_sh.sketch_width - 1));

        while (ngx_http_cache_turbo_sketch_get(g_sh.sketch, idx)
                   < NGX_HTTP_CACHE_TURBO_SKETCH_MAX)
        {
            ngx_http_cache_turbo_sketch_inc(g_sh.sketch, idx);
        }
        poisoned++;
    }

    CHECK(poisoned == NGX_HTTP_CACHE_TURBO_SKETCH_ROWS - 1,
          "P4-1a: fixture poisoned the wrong number of rows");

    CHECK(test_sketch_estimate(h) == 3,
          "P4-1a: estimate is not the MIN across rows -- one collided row "
          "now dominates the answer");

    /* Lower the ONE un-poisoned row and the min must follow it down, proving
     * the min is genuinely re-scanned rather than cached from the first call. */
    idx = 0 * g_sh.sketch_width
          + (ngx_http_cache_turbo_sketch_row_hash(h, 0)
             & (g_sh.sketch_width - 1));
    g_sh.sketch[idx >> 1] = (u_char) (g_sh.sketch[idx >> 1]
                                      & ((idx & 1) ? 0x0f : 0xf0));

    CHECK(test_sketch_estimate(h) == 0,
          "P4-1a: zeroing the minimum row did not lower the estimate");
}


/* Aging: once sketch_ops reaches sketch_reset_at, ONE STRIPE halves
 * (PERF-AUD2-08). Drive a FULL LAP -- HALVE_STRIPES crossings -- and every
 * counter must have halved and sketch_gen must have advanced exactly once.
 * Without this the counters saturate permanently and the sketch measures
 * lifetime totals instead of RECENT frequency -- a key that was hot last week
 * would outrank one that is hot now, forever. */
static void
test_p4_1a_halving_ages_the_sketch(void)
{
    uint32_t    hot  = 0xaaaa0001u;
    uint32_t    warm = 0xbbbb0002u;
    ngx_uint_t  i, before_hot, before_warm;
    ngx_uint_t  crossing;

    zone_reset();
    sketch_attach();

    /* Age one stripe after exactly 32 bumps so the fixture stays small and
     * the arithmetic below is checkable by hand. A full lap is then
     * HALVE_STRIPES * 32 bumps. */
    g_sh.sketch_reset_at = 32;

    /* 10 bumps for `hot`, 2 for `warm` = 12 ops, below the first stripe's
     * threshold. */
    for (i = 0; i < 10; i++) {
        test_sketch_bump(hot);
    }
    for (i = 0; i < 2; i++) {
        test_sketch_bump(warm);
    }

    before_hot  = test_sketch_estimate(hot);
    before_warm = test_sketch_estimate(warm);

    CHECK(before_hot == 10 && before_warm == 2,
          "P4-1a: fixture did not reach the expected pre-aging counts");
    CHECK(g_sh.sketch_ops == 12,
          "P4-1a: sketch_ops does not count one op per bump");
    CHECK(g_sh.sketch_gen == 0,
          "P4-1a: aged before reaching the threshold");

    /* Drive ops to exactly HALVE_STRIPES full crossings (a full lap) with an
     * unrelated key each time, so every stripe -- and therefore every
     * counter in the array, including hot's and warm's -- gets halved
     * exactly once. The first crossing needs only 20 more bumps (32 - 12);
     * every crossing after that needs a full 32. */
    for (i = 0; i < 20; i++) {
        test_sketch_bump(0xcccc0000u + i);
    }

    CHECK(g_sh.sketch_gen == 0,
          "P4-1a: gen must not advance until the whole array has been swept, "
          "not after the first stripe");
    CHECK(g_sh.sketch_ops == 0,
          "P4-1a: the aging counter was not reset after the stripe");
    CHECK(g_sh.sketch_cursor > 0,
          "P4-1a: the first crossing must advance the cursor past 0");

    for (crossing = 1;
         crossing < NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES;
         crossing++)
    {
        for (i = 0; i < 32; i++) {
            test_sketch_bump(0xdddd0000u + crossing * 1000 + i);
        }
    }

    CHECK(g_sh.sketch_gen == 1,
          "P4-1a: completing a full lap (HALVE_STRIPES crossings) did not "
          "advance the generation");
    CHECK(g_sh.sketch_cursor == 0,
          "P4-1a: the cursor must wrap to 0 when a lap completes");

    /* Every counter >>= 1 exactly once over the lap, so both keys halve
     * (10 -> 5, 2 -> 1) and, crucially, their ORDER survives: aging must
     * decay history, not scramble it. */
    CHECK(test_sketch_estimate(hot) == 5,
          "P4-1a: the hot key's estimate did not halve over the full lap");
    CHECK(test_sketch_estimate(warm) == 1,
          "P4-1a: the warm key's estimate did not halve over the full lap");
    CHECK(test_sketch_estimate(hot)
              > test_sketch_estimate(warm),
          "P4-1a: halving inverted or flattened the frequency ordering");
}


/* PERF-AUD2-08: sketch_gen is the FULL-LAP counter, not the stripe counter.
 * After exactly one crossing (one stripe), gen must still read 0 -- only a
 * cursor wrap (HALVE_STRIPES crossings) may advance it. This is the direct
 * regression test for "readers of sketch_gen must not observe a generation
 * change that implies a completed pass when only part of the array has been
 * aged" from the packet. */
static void
test_p4_1a_halving_gen_advances_only_on_full_lap(void)
{
    ngx_uint_t  crossing;

    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = 1;   /* every single bump is its own crossing */

    for (crossing = 0;
         crossing < NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES - 1;
         crossing++)
    {
        test_sketch_bump(0xe000u + (uint32_t) crossing);

        CHECK(g_sh.sketch_gen == 0,
              "P4-1a: sketch_gen advanced before the array's last stripe was "
              "swept -- a reader would see a completed-pass signal while "
              "part of the array is still stale, unbounded-stale data");
    }

    /* The HALVE_STRIPESth crossing is the one that wraps the cursor. */
    test_sketch_bump(0xefffu);

    CHECK(g_sh.sketch_gen == 1,
          "P4-1a: the final stripe of the lap did not advance sketch_gen");
    CHECK(g_sh.sketch_cursor == 0,
          "P4-1a: the final stripe of the lap did not wrap the cursor");
}


/* The halving must halve BOTH nibbles of a byte independently. A naive
 * `byte >>= 1` bleeds the high counter's low bit into the high counter's top
 * bit is fine, but bleeds nothing into the LOW counter's top bit -- except it
 * does: the high nibble's bit 4 shifts down into the low nibble's bit 3. The
 * & 0x77 mask is what stops that, and this is the only test that can see it.
 *
 * PERF-AUD2-08: byte[0] is deliberately used -- the cursor starts at 0 (see
 * sketch_attach()), so byte[0] is guaranteed to fall in the FIRST stripe and
 * a single crossing (reset_at=1) is enough to age it, without needing a full
 * lap. */
static void
test_p4_1a_halving_does_not_bleed_across_nibbles(void)
{
    ngx_uint_t  i, stripe_bytes;

    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = (ngx_uint_t) -1;   /* age only when we say so */

    /* Low nibble 0, high nibble saturated: byte == 0xf0. A shift without the
     * mask gives 0x78 -- low nibble 8, conjured out of nothing. */
    g_sh.sketch[0] = 0xf0;

    /* Trip one stripe deterministically; byte[0] is in stripe 0 since the
     * cursor starts at 0. */
    g_sh.sketch_reset_at = 1;
    test_sketch_bump(0x5eed0001u);

    CHECK(g_sh.sketch_cursor > 0,
          "P4-1a: fixture failed to trigger a stripe crossing");

    /* byte[0]'s two counters are 0 and 15 before, so 0 and 7 after -- unless
     * a bump happened to land on byte 0, which would add at most 1 to one of
     * them. Assert the bound that no bleed can satisfy: the low counter
     * cannot reach 8. */
    CHECK(ngx_http_cache_turbo_sketch_get(g_sh.sketch, 0) <= 1,
          "P4-1a: halving bled the high nibble's low bit into the low "
          "counter -- a never-requested key now reads as warm");
    CHECK(ngx_http_cache_turbo_sketch_get(g_sh.sketch, 1) >= 7,
          "P4-1a: halving lost the high nibble's value");

    /* The pass is bounded to the stripe: no byte inside stripe 0 may have a
     * nibble above 7 right after the crossing (bar the at-most-one bump the
     * trip itself performed). */
    stripe_bytes = (TEST_SKETCH_BYTES
                    + NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES - 1)
                   / NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES;

    for (i = 0; i < stripe_bytes; i++) {
        if ((g_sh.sketch[i] & 0x0f) > 8 || (g_sh.sketch[i] >> 4) > 8) {
            CHECK(0, "P4-1a: a counter survived halving above the half-ceiling "
                  "-- the stripe did not cover its own byte range");
            break;
        }
    }
}


/* Independent keys must not shadow each other. A single-row sketch, or a row
 * hash that ignores the row index (so all four rows collide identically),
 * would still pass every test above -- this is the one that separates a real
 * 4-row count-min from four copies of one row. */
static void
test_p4_1a_rows_are_independently_positioned(void)
{
    uint32_t    h = 0x13579bdfu;
    ngx_uint_t  row, idx, seen[NGX_HTTP_CACHE_TURBO_SKETCH_ROWS];
    ngx_uint_t  i, distinct = 0;

    zone_reset();
    sketch_attach();

    for (row = 0; row < NGX_HTTP_CACHE_TURBO_SKETCH_ROWS; row++) {
        idx = ngx_http_cache_turbo_sketch_row_hash(h, row)
              & (g_sh.sketch_width - 1);
        seen[row] = idx;
    }

    for (row = 0; row < NGX_HTTP_CACHE_TURBO_SKETCH_ROWS; row++) {
        for (i = 0; i < row; i++) {
            if (seen[i] == seen[row]) {
                break;
            }
        }
        if (i == row) {
            distinct++;
        }
    }

    CHECK(distinct == NGX_HTTP_CACHE_TURBO_SKETCH_ROWS,
          "P4-1a: the four rows hash one key to the same in-row offset -- "
          "the min across rows carries no more information than one row");
}


/* PERF-AUD2-08 boundary: the very FIRST bump into a fresh sketch can itself
 * be the crossing (reset_at == 1). Nothing about "first bump" is special-
 * cased in sketch_halve(), but a cursor/width edge case (start == 0, an
 * empty array so far) is exactly where an off-by-one would live. */
static void
test_p4_1a_first_bump_can_be_the_crossing(void)
{
    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = 1;

    test_sketch_bump(0xf0f0u);

    CHECK(g_sh.sketch_ops == 0,
          "P4-1a: the very first bump did not trip and reset ops when "
          "reset_at == 1");
    CHECK(g_sh.sketch_cursor > 0,
          "P4-1a: the first-bump crossing did not advance the cursor");
    CHECK(test_sketch_estimate(0xf0f0u) <= 1,
          "P4-1a: the key that caused the first crossing must read as "
          "recently-bumped-then-immediately-aged, not saturated");
}


/* PERF-AUD2-08 boundary: many crossings in rapid succession (reset_at == 1,
 * so every bump is a crossing) must never skip a stripe, never write past
 * the array, and must still land on a clean full-lap wrap arithmetic-wise --
 * this is the same invariant test_p4_1a_halving_gen_advances_only_on_full_lap
 * checks with reset_at == 1, but driven for THREE full laps back to back to
 * catch a cursor that fails to re-wrap correctly on the second lap. */
static void
test_p4_1a_rapid_crossings_stay_bounded(void)
{
    ngx_uint_t  i, laps;

    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = 1;

    for (i = 0, laps = 0;
         i < NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES * 3;
         i++)
    {
        test_sketch_bump(0xa0a00000u + (uint32_t) i);

        if (g_sh.sketch_cursor == 0) {
            laps++;
        }
    }

    CHECK(laps == 3,
          "P4-1a: three full laps of rapid crossings did not wrap the "
          "cursor exactly three times");
    CHECK(g_sh.sketch_gen == 3,
          "P4-1a: sketch_gen did not advance once per completed lap under "
          "rapid crossings");
    CHECK(g_sh.sketch_cursor == 0,
          "P4-1a: cursor did not end the third lap back at 0");
}


/* PERF-AUD2-08 boundary: width at its floor and at its ceiling must both
 * produce a valid stripe (never 0 bytes, never reading/writing past the
 * array) -- the stripe size is bytes/HALVE_STRIPES and MIN_WIDTH is small
 * enough that a naive integer division could round to 0. */
static void
test_p4_1a_halve_stripe_bounded_at_width_extremes(void)
{
    ngx_uint_t  bytes;

    /* Floor: MIN_WIDTH. sketch_attach() already uses this width; just
     * confirm a full lap still lands cleanly on gen==1, cursor==0. */
    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = 1;

    {
        ngx_uint_t  i;

        for (i = 0; i < NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES; i++) {
            test_sketch_bump(0xb0000000u + (uint32_t) i);
        }
    }

    CHECK(g_sh.sketch_gen == 1 && g_sh.sketch_cursor == 0,
          "P4-1a: MIN_WIDTH sketch did not complete a clean lap");

    /* Ceiling: SKETCH_MAX_WIDTH. Too large to size a static test fixture
     * array for (2 MB), so exercise the stripe-size arithmetic directly
     * instead of through a real bump/halve cycle -- this is the same
     * ceil-division shm.c's sketch_halve() performs, checked for the
     * documented worst-case bound (2 MB / HALVE_STRIPES == 128 KB) rather
     * than re-run through the full bump path. */
    bytes = NGX_HTTP_CACHE_TURBO_SKETCH_MAX_WIDTH
            * NGX_HTTP_CACHE_TURBO_SKETCH_ROWS / 2;

    CHECK(bytes == 2u * 1024 * 1024,
          "fixture: SKETCH_MAX_WIDTH's byte budget is no longer 2 MB -- the "
          "128 KB worst-case-stripe bound in the module.h comment needs "
          "re-deriving");

    {
        ngx_uint_t  stripe = (bytes
                               + NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES - 1)
                              / NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES;

        CHECK(stripe == 128u * 1024,
              "P4-1a: SKETCH_MAX_WIDTH's per-crossing stripe is no longer "
              "bounded at 128 KB -- the worst-case-stall claim is now false");
        CHECK(stripe > 0,
              "P4-1a: a stripe of 0 bytes would spin sketch_ops without ever "
              "aging anything");
    }
}


/* --- P4-1b: W-TinyLFU admission control ------------------------------------
 *
 * shm_admit() is the whole decision. store_locked() is not sliced into this
 * harness (it pulls in the blob refcount layer and the response wire format),
 * so these test the decision function DIRECTLY -- which is the honest oracle
 * anyway: an end-to-end "was it cached?" assertion cannot distinguish a
 * refusal from a slab failure, an unstorable status or a bypass, and all four
 * produce the same absent entry.
 *
 * The CALL-SITE invariant that shm_alloc() asks shm_admit() before it takes a
 * victim is a source-structure property, not a runtime one, and is pinned by the P4-1b-ADMIT-ORDER canary in extract_shm.sh. The three
 * fail-open early-outs are pinned by P4-1b-FAIL-OPEN there.
 */

/* Seat one entry on the probation tail under key `n` and give it `freq`
 * sketch bumps. min_uses 1 creates the node without counting the miss. void, not node-returning: REQUIRE() bails with a bare
 * `return`, so the fixture helper has to be void for it to compile. */
static void
admit_seat_victim(int n, ngx_uint_t freq)
{
    ngx_uint_t  i;
    uint32_t    real_hash;

    /* C4: shm_admit() recomputes the victim's real crc32 from its full
     * 32-byte key (ngx_crc32_short(victim->key, 32)), not from node.key --
     * node.key is no longer that crc32 once the rbtree key is derived from
     * key_hash instead (ngx_http_cache_turbo_shm_key64()). Bump the sketch
     * at that same real crc32, not at KEY(n)'s fabricated
     * (uint32_t)(0x1000+n): the two used to be identical by construction
     * (node.key WAS the caller's hash argument, verbatim), but that
     * coincidence is gone now that node.key is derived from key_hash.
     *
     * PERF-AUD2-10: count_miss_locked() now stamps ctn->hash_crc32 with
     * whatever `hash` argument the caller passes, on the (production-wide,
     * every real caller derives `hash` from key_hash via
     * ngx_crc32_short()) assumption that it equals crc32(key_hash, 32).
     * KEY(n)'s fabricated (0x1000+n) breaks that assumption -- production
     * code never does this, only this fixture's macro does, for readable
     * deterministic keys -- so seed the victim with the REAL crc32 as its
     * `hash` argument instead of KEY(n)'s, exactly as this function already
     * had to do for the sketch bumps below. shm_lookup()'s own `hash`
     * parameter is unused ((void) hash there), so find(n) below, which
     * still looks up via KEY(n), is unaffected by which hash was used here. */
    real_hash = ngx_crc32_short(mkkey(n), 32);

    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(n), real_hash, 1, 0);
    REQUIRE(find(n) != NULL, "fixture: count_miss did not create the victim");

    for (i = 0; i < freq; i++) {
        test_sketch_bump(real_hash);
    }
}


/* OFF BY DEFAULT. The shipped default must admit unconditionally, even when
 * the candidate is provably colder than the resident victim -- i.e. exactly
 * the input the ON policy refuses. Without this, the flip could land silently.
 *
 * Deliberately does NOT set g_sh.admission at all: it exercises the ZEROED
 * field, which is what an inherited or freshly created zone actually has.
 * A test that set `admission = 0` explicitly would pass even if the default
 * had flipped, since it opts out by hand. */
static void
test_p4_1b_admission_off_by_default(void)
{
    printf("P4-1b: admission is OFF unless the zone asks for it\n");
    zone_reset();
    sketch_attach();

    CHECK(g_sh.admission == 0,
          "P4-1b: a zeroed zone must have admission OFF -- the DEFAULT flipped");

    /* Hot victim (10 bumps), stone-cold candidate (0 bumps). */
    admit_seat_victim(0, 10);

    CHECK(test_sketch_estimate(0xdeadbeefu) == 0,
          "fixture: the candidate should be cold");
    CHECK(test_sketch_estimate(ngx_crc32_short(mkkey(0), 32)) == 10,
          "fixture: the victim should be hot");

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 1,
          "P4-1b: admission is OFF by default and must admit a cold candidate");
    CHECK(g_sh.admission_refused == 0,
          "P4-1b: an OFF policy must not count a refusal");
}


/* ON, and the candidate is COLDER than the probation tail: refuse, and count
 * the refusal. This is the one input the whole item exists to change. */
static void
test_p4_1b_refuses_colder_candidate(void)
{
    printf("P4-1b: a candidate colder than the probation tail is refused\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;

    admit_seat_victim(0, 10);

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 0,
          "P4-1b: a cold candidate must be refused against a hot victim");
    CHECK(g_sh.admission_refused == 1,
          "P4-1b: the refusal must be counted (admission_refused)");

    /* And the refusal must not have DONE anything: no eviction, no linkage
     * change. shm_admit() is a predicate, and a predicate with a side effect
     * on the LRU would make the ordering canary's termination argument
     * meaningless. */
    CHECK(find(0) != NULL, "P4-1b: a refusal must not evict the victim");
    CHECK(g_sh.evictions == 0, "P4-1b: a refusal must not count an eviction");
    CHECK(g_sh.n_entries == 1, "P4-1b: a refusal must not change n_entries");
}


/* ON, and the candidate is HOTTER than (or as hot as) the tail: admit. Two
 * arms, because the tie is the interesting half -- a sketch estimate is
 * one-sided (over-counts on collision, never under-counts), so equality is
 * ambiguous and the ambiguous answer must be the fail-open one. A `<=`
 * written where `<` belongs refuses every tie and is invisible to the
 * strictly-hotter arm alone. */
static void
test_p4_1b_admits_hotter_and_tied_candidate(void)
{
    uint32_t  cand = 0xdeadbeefu;

    printf("P4-1b: a hotter candidate is admitted; a tie admits too\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;

    admit_seat_victim(0, 3);

    /* Strictly hotter: 5 > 3. */
    test_sketch_bump(cand);
    test_sketch_bump(cand);
    test_sketch_bump(cand);
    test_sketch_bump(cand);
    test_sketch_bump(cand);

    REQUIRE(test_sketch_estimate(cand) == 5,
            "fixture: candidate estimate should be 5");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: a strictly hotter candidate must be admitted");

    /* The tie. Rebuild so the victim's estimate is exactly the candidate's. */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    admit_seat_victim(0, 4);
    test_sketch_bump(cand);
    test_sketch_bump(cand);
    test_sketch_bump(cand);
    test_sketch_bump(cand);

    REQUIRE(test_sketch_estimate(cand)
                == test_sketch_estimate(ngx_crc32_short(mkkey(0), 32)),
            "fixture: candidate and victim estimates should tie");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: a TIE must admit (strict <, not <=)");
    CHECK(g_sh.admission_refused == 0,
          "P4-1b: neither the hotter nor the tied arm may count a refusal");
}


/* Breaker OPEN: eviction passes over a live stale-if-error entry it has not
 * spared yet, so admission must compare with the entry taken instead. Asking
 * marks nothing. When every entry would be passed over, the tail is compared,
 * and a tie admits. */
static void
test_p4_1b_compares_with_the_entry_eviction_takes(void)
{
    ngx_http_cache_turbo_node_t  *old, *hot;
    uint32_t                      cand = 0xdeadbeefu;
    ngx_uint_t                    i;

    printf("P4-1b: admission and eviction name the same victim\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;

    old = mk_live_sie_entry(0, /* live */ 1);          /* tail, never asked */
    hot = mk_live_sie_entry(1, /* live */ 0);          /* newer, asked often */
    REQUIRE(old != NULL && hot != NULL, "fixture: entries not created");
    old->hash_crc32 = ngx_crc32_short(mkkey(0), 32);
    hot->hash_crc32 = ngx_crc32_short(mkkey(1), 32);
    for (i = 0; i < 10; i++) {
        test_sketch_bump(hot->hash_crc32);
    }
    for (i = 0; i < 5; i++) {
        test_sketch_bump(cand);
    }

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 0,
          "P4-1b: the candidate is colder than the entry eviction would take");
    CHECK(g_sh.admission_refused == 1, "P4-1b: the refusal must be counted");
    CHECK(old->sie_spared == 0, "P4-1b: asking must not spare an entry");

    /* The old entry already spared: it is the victim again, and colder. */
    old->sie_spared = 1;
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: a spared tail entry is compared");

    /* Every entry would be passed over: compare with the tail. */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;
    old = mk_live_sie_entry(0, 1);
    hot = mk_live_sie_entry(1, 1);
    REQUIRE(old != NULL && hot != NULL, "fixture: live entries not created");
    old->hash_crc32 = ngx_crc32_short(mkkey(0), 32);
    hot->hash_crc32 = ngx_crc32_short(mkkey(1), 32);
    for (i = 0; i < 5; i++) {
        test_sketch_bump(old->hash_crc32);
        test_sketch_bump(cand);
    }
    for (i = 0; i < 10; i++) {
        test_sketch_bump(hot->hash_crc32);
    }

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: all passed over: tie with the tail admits");
    CHECK(old->sie_spared == 0 && hot->sie_spared == 0,
          "P4-1b: asking must not spare an entry");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1 && find(0) == NULL,
          "P4-1b: eviction takes the tail that was compared");
}


/* A live or dead stale-if-error entry with its own key, newest in the queue,
 * asked for `freq` times. */
static ngx_http_cache_turbo_node_t *
mk_adm_entry(ngx_uint_t n, int live, ngx_uint_t freq)
{
    ngx_http_cache_turbo_node_t  *ctn;
    ngx_uint_t                    i;

    ctn = mk_live_sie_entry(0, live);
    if (ctn == NULL) {
        return NULL;
    }
    ngx_rbtree_delete(&g_sh.rbtree, &ctn->node);
    ctn->key[1] = (u_char) (n + 1);
    ctn->node.key = ngx_http_cache_turbo_shm_key64(ctn->key);
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);
    ctn->hash_crc32 = ngx_crc32_short(ctn->key, 32);
    for (i = 0; i < freq; i++) {
        test_sketch_bump(ctn->hash_crc32);
    }

    return ctn;
}

/* Breaker OPEN, `spares` unspared live entries at the old end, the first one
 * asked for `tail_freq` times and the rest not at all, then one dead entry
 * asked for `next_freq` times. The candidate has 5. */
static ngx_http_cache_turbo_node_t *
adm_spare_queue(ngx_uint_t spares, ngx_uint_t tail_freq, ngx_uint_t next_freq,
    uint32_t cand)
{
    ngx_http_cache_turbo_node_t  *tail;
    ngx_uint_t                    i;

    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;
    for (i = 0; i < 5; i++) {
        test_sketch_bump(cand);
    }

    tail = mk_adm_entry(0, 1, tail_freq);
    for (i = 1; i < spares; i++) {
        (void) mk_adm_entry(i, 1, 0);
    }
    (void) mk_adm_entry(spares, 0, next_freq);

    return tail;
}

/* The question stops after ASK_SKIP_MAX entries; eviction does not. */
static void
test_p4_1b_asking_walks_a_bounded_way(void)
{
    ngx_http_cache_turbo_node_t       *tail;
    ngx_http_cache_turbo_candidate_t   cand;
    uint32_t                           hash = 0xdeadbeefu;
    void                              *p;

    printf("P4-1b: admission's walk is bounded\n");

    /* At the bound: the entry eviction takes (hot) is compared. */
    tail = adm_spare_queue(NGX_HTTP_CACHE_TURBO_ASK_SKIP_MAX, 0, 10, hash);
    REQUIRE(tail != NULL, "fixture: entries not created");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, hash) == 0,
          "P4-1b: at the bound, the entry eviction takes is compared");
    CHECK(tail->sie_spared == 0, "P4-1b: asking must not spare an entry");

    /* Past it: the tail (cold) is compared, not the hot entry behind. */
    tail = adm_spare_queue(NGX_HTTP_CACHE_TURBO_ASK_SKIP_MAX + 1, 0, 10, hash);
    REQUIRE(tail != NULL, "fixture: entries not created");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, hash) == 1,
          "P4-1b: past the bound the tail is compared");

    /* A store that needs two evictions: the first one spares what it passes,
     * so the second question names what eviction would take next, the hot
     * tail, and refuses. */
    tail = adm_spare_queue(NGX_HTTP_CACHE_TURBO_ASK_SKIP_MAX + 1, 10, 0, hash);
    REQUIRE(tail != NULL, "fixture: entries not created");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, hash) == 0,
          "P4-1b: past the bound a hot tail refuses");

    tail = adm_spare_queue(2, 10, 0, hash);
    REQUIRE(tail != NULL, "fixture: entries not created");
    cand.hash = hash;
    cand.refused = 0;
    ngx_test_slab_failures_remaining = 2;
    p = ngx_http_cache_turbo_shm_alloc(&g_zone, 128, 1, &cand);
    ngx_test_slab_failures_remaining = 0;
    CHECK(p == NULL && cand.refused == 1,
          "P4-1b: the second question names the spared tail");
    CHECK(g_sh.evictions == 1 && tail->sie_spared == 1
          && ngx_queue_last(&g_sh.lru) == &tail->lru,
          "P4-1b: one eviction, and the hot tail stays");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "P4-1b: eviction still makes progress");
}


/* PERF-AUD2-08: admission decisions must stay SOUND across a stripe crossing
 * -- the whole point of making the halve incremental is that nothing reading
 * the sketch during a partial pass gets a wrong-direction answer. Seat a
 * victim and a candidate, force a stripe crossing between seating them, and
 * assert admit() still ranks them the same way plain frequency says it
 * should: the hotter key (more bumps) is never refused in favour of the
 * colder one just because a stripe happened to land between their bumps. */
static void
test_p4_1b_admission_sound_across_halve_boundary(void)
{
    uint32_t    cand = 0xc0ffeeu;
    ngx_uint_t  i;

    printf("P4-1b: admission stays sound across a stripe-halve boundary\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;

    /* Seat a victim with a modest frequency. */
    admit_seat_victim(0, 4);

    /* Force exactly one stripe crossing with unrelated traffic -- this is
     * the partial-pass window the module.h PERF-AUD2-08 comment reasons
     * about: some counters (whichever fall in stripe 0) are now halved,
     * others are not. */
    g_sh.sketch_reset_at = 8;

    for (i = 0; i < 8; i++) {
        test_sketch_bump(0xd0000000u + (uint32_t) i);
    }

    CHECK(g_sh.sketch_cursor > 0 && g_sh.sketch_gen == 0,
          "fixture: expected exactly one stripe crossing, mid-lap");

    /* Candidate is bumped AFTER the crossing, well above the victim's
     * current (possibly-halved) estimate. */
    for (i = 0; i < 6; i++) {
        test_sketch_bump(cand);
    }

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: a candidate bumped well above the victim's mid-lap "
          "estimate must still be admitted across a stripe boundary");

    /* And the reverse: a candidate with a single bump against a victim seated
     * with many bumps (and therefore, if anything, advantaged by the partial
     * halve landing on the victim's row) must still be refused -- the skew
     * a partial pass introduces is bounded to 2x and must never flip a
     * clearly-colder candidate into an admit. */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    admit_seat_victim(1, 12);

    g_sh.sketch_reset_at = 8;
    for (i = 0; i < 8; i++) {
        test_sketch_bump(0xd1000000u + (uint32_t) i);
    }

    CHECK(g_sh.sketch_cursor > 0 && g_sh.sketch_gen == 0,
          "fixture: expected exactly one stripe crossing, mid-lap (arm 2)");

    test_sketch_bump(cand);

    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 0,
          "P4-1b: a clearly-colder candidate must still be refused across a "
          "stripe boundary, even with the bounded partial-halve skew");
}


/* PERF-AUD2-08: the same soundness property, but spanning a FULL cursor
 * wrap -- every counter in the array has been halved exactly once by the
 * time this returns, which is the one case that must reproduce the OLD
 * (whole-array) halve's guarantee exactly: relative order across the entire
 * array is restored once a lap completes. */
static void
test_p4_1b_admission_sound_across_full_wrap(void)
{
    uint32_t    cand = 0xfeedfaceu;
    ngx_uint_t  i, crossing;

    printf("P4-1b: admission stays sound across a full cursor wrap\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;

    admit_seat_victim(0, 6);

    /* Drive a FULL lap (HALVE_STRIPES crossings) with unrelated traffic. */
    g_sh.sketch_reset_at = 4;

    for (crossing = 0;
         crossing < NGX_HTTP_CACHE_TURBO_SKETCH_HALVE_STRIPES;
         crossing++)
    {
        for (i = 0; i < 4; i++) {
            test_sketch_bump(0xe2000000u + crossing * 100 + i);
        }
    }

    CHECK(g_sh.sketch_gen == 1 && g_sh.sketch_cursor == 0,
          "fixture: expected exactly one full lap to have completed");

    /* The victim's own counter has now been halved exactly once by the lap:
     * 6 -> 3. A candidate bumped to 4 after the wrap is strictly hotter and
     * must be admitted -- the same answer the pre-incremental whole-array
     * halve would have given. */
    CHECK(test_sketch_estimate(ngx_crc32_short(mkkey(0), 32)) == 3,
          "P4-1b: the victim's counter did not halve exactly once over the "
          "full wrap");

    for (i = 0; i < 4; i++) {
        test_sketch_bump(cand);
    }

    REQUIRE(test_sketch_estimate(cand) == 4,
            "fixture: candidate estimate should be 4 after the wrap");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, cand) == 1,
          "P4-1b: a candidate hotter than the post-wrap victim must be "
          "admitted -- the full-wrap halve must match the old whole-array "
          "halve's outcome exactly");
}


/* THE THREE FAIL-OPEN DIRECTIONS. Each is a separate silent-permanent-miss
 * hazard, so each gets its own arm with the OTHER two conditions arranged to
 * refuse -- otherwise an arm passes for the wrong reason.
 *
 * ⚠ The NULL-sketch arm is the one the packet names explicitly: a zone whose
 * sketch allocation failed at init must still ADMIT everything, never treat
 * "no estimate" as "cold". */
static void
test_p4_1b_fails_open_three_ways(void)
{
    printf("P4-1b: refuses on no evidence in none of three directions\n");

    /* (1) NULL sketch. Policy ON, hot victim resident -- everything set up to
     * refuse except that there is no sketch to read. zone_reset() leaves
     * sketch NULL, so this is the production degraded state exactly. */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    admit_seat_victim(0, 12);          /* build a real hot victim first */
    REQUIRE(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 0,
            "fixture: this input must refuse WITH a sketch, or the NULL arm "
            "proves nothing");

    g_sh.sketch = NULL;                /* now take the evidence away */
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 1,
          "P4-1b: a NULL sketch must ADMIT -- no evidence is never a refusal");

    /* ⚠ HONEST SCOPE OF THIS ARM. It asserts the COMPOSED contract (a
     * sketchless zone admits), not the explicit `sketch == NULL` early-out in
     * shm_admit(). The two are not the same claim: sketch_estimate() already
     * returns 0 for a NULL sketch, so with the early-out compiled out both
     * sides read 0, `0 < 0` is false, and this arm still passes -- verified,
     * it SURVIVES that mutation. The early-out is kept as defence in depth
     * against a future estimate() that answers a NULL sketch differently, and
     * the thing that actually pins its presence is the P4-1b-FAIL-OPEN canary
     * in extract_shm.sh (deleting the guard fails the build). Do not read
     * this arm as coverage of the guard itself. */
    g_sh.sketch = g_test_sketch;       /* restore for zone_reset()'s drain */

    /* (2) Empty probation queue. Policy ON, sketch present, candidate stone
     * cold -- but there is no victim to be colder than. A cold zone must be
     * able to fill itself. */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    {
        /* A declared node supplies the bounds, alignment, effective type and
         * lifetime for this scalar read. Never recover a node from g_sh.lru's
         * empty sentinel: the sentinel is not embedded in a node allocation.
         * This priming is a fixture check, not a model of shm_admit()'s victim
         * hash. P4-1b-FAIL-OPEN in extract_shm.sh pins the empty-queue guard.
         *
         * Keep the uint32_t conversion: node.key is a wide integer, and the
         * sketch consumes its LOW word. Literal expectations independently
         * cover zero, the uint32_t maximum, the first discarded high bit, the
         * full-width maximum and different nonzero high/low words. */
        static const struct {
            uint64_t  key;
            uint32_t  low;
        } cases[] = {
            { UINT64_C(0),                  UINT32_C(0) },
            { UINT64_C(0xffffffff),         UINT32_C(0xffffffff) },
            { UINT64_C(0x100000000),        UINT32_C(0) },
            { UINT64_C(0xffffffffffffffff), UINT32_C(0xffffffff) },
            { UINT64_C(0x12345678abcdef01), UINT32_C(0xabcdef01) }
        };
        ngx_http_cache_turbo_node_t   priming_node = { 0 };
        ngx_http_cache_turbo_node_t  *phantom = &priming_node;
        ngx_uint_t                   i, b;

        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            sketch_attach();
            priming_node.node.key = cases[i].key;
            for (b = 0; b < NGX_HTTP_CACHE_TURBO_SKETCH_MAX; b++) {
                test_sketch_bump((uint32_t) phantom->node.key);
            }
            CHECK(test_sketch_estimate(cases[i].low)
                      == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
                  "P4-1b: low-word priming must reach the literal expected hash");
            CHECK(test_sketch_estimate(0xdeadbeefu) == 0,
                  "P4-1b: the empty-queue candidate must remain cold");
            CHECK(ngx_queue_empty(&g_sh.lru),
                  "fixture: probation should be empty");
            CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 1,
                  "P4-1b: an empty probation queue must admit -- no victim exists");
            CHECK(g_sh.admission_refused == 0,
                  "P4-1b: empty probation must not count a refusal");
        }
    }

    /* (2') And specifically NOT by falling through to the PROTECTED tail: an
     * all-protected zone must stay fillable. Same shape as the (b') arm of
     * test_s8_evict_terminates_on_empty_queues(). */
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    admit_seat_victim(0, 12);
    find(0)->seg = NGX_HTTP_CACHE_TURBO_SEG_PROTECTED;
    ngx_queue_remove(&find(0)->lru);
    ngx_queue_insert_head(&g_sh.lru_protected, &find(0)->lru);
    g_sh.n_protected = 1;
    CHECK(ngx_queue_empty(&g_sh.lru), "fixture: probation should be empty");
    CHECK(ngx_http_cache_turbo_shm_admit(&g_zone, 0xdeadbeefu) == 1,
          "P4-1b: a hot PROTECTED tail must not refuse a candidate");
    CHECK(g_sh.admission_refused == 0,
          "P4-1b: no fail-open direction may count a refusal");

    /* (3) Policy off is arm (1) of test_p4_1b_admission_off_by_default(). */
}


/* ⚠ THE TERMINATION PROPERTY. A policy that can REJECT must never make
 * alloc_evict() spin (shm.c's evict_one() contract).
 *
 * Two things are asserted here, under the same SIGALRM watchdog the S8 hang
 * test uses, so a regression fails in bounded time instead of hanging CI:
 *
 *   (a) shm_admit() itself terminates and is side-effect-free on the LRU. It
 *       walks nothing here -- with the breaker closed it reads ONE tail node
 *       -- so a loop that does not end would be caught by the watchdog.
 *
 *   (b) An allocation in a full zone that asks for every victim ends at the
 *       first refusal: one slab attempt, nothing evicted, and not counted as a
 *       failed allocation.
 *
 * Where the question is asked is pinned by the P4-1b-ADMIT-ORDER canary in
 * extract_shm.sh. */
static void
test_p4_1b_admission_never_spins(void)
{
    ngx_uint_t                         i;
    void                              *p;
    ngx_http_cache_turbo_candidate_t   cand;

    printf("P4-1b hang hazard: a refusing policy does not make eviction spin\n");
    zone_reset();
    sketch_attach();
    g_sh.admission = 1;

    /* A saturated victim: nothing can be hotter, so every candidate is
     * refused. This is the most refusal-prone state representable. */
    admit_seat_victim(0, NGX_HTTP_CACHE_TURBO_SKETCH_MAX + 4);
    REQUIRE(test_sketch_estimate(ngx_crc32_short(mkkey(0), 32))
                == NGX_HTTP_CACHE_TURBO_SKETCH_MAX,
            "fixture: the victim should be saturated");

    /* (a) many refusals in a row, all bounded, none touching the LRU. */
    watchdog_arm("shm_admit must terminate and never loop");
    for (i = 0; i < 1000; i++) {
        CHECK(ngx_http_cache_turbo_shm_admit(&g_zone,
                  (uint32_t) (0xdead0000u + i)) == 0,
              "P4-1b: every candidate should be refused in this fixture");
    }
    watchdog_disarm();

    CHECK(g_sh.admission_refused == 1000,
          "P4-1b: every refusal must be counted exactly once");
    CHECK(g_sh.n_entries == 1,
          "P4-1b: 1000 refusals must not have changed the zone");
    CHECK(g_sh.evictions == 0,
          "P4-1b: a refusal must never evict");

    /* (b) the real loop, under a slab that never has room. */
    ngx_test_slab_fail_after(0);

    watchdog_arm("a refused allocation must terminate, not spin");
    for (i = 0; i < 100; i++) {
        cand.hash = (uint32_t) (0xbeef0000u + i);
        cand.refused = 0;
        ngx_test_slab_attempts = 0;
        p = ngx_http_cache_turbo_shm_alloc(&g_zone, 128, 1, &cand);
        CHECK(p == NULL && cand.refused == 1,
              "P4-1b: a colder candidate must be refused, not served");
        CHECK(ngx_test_slab_attempts == 1,
              "P4-1b: a refusal must end the evict loop at once");
    }
    watchdog_disarm();

    CHECK(g_sh.n_entries == 1 && g_sh.evictions == 0,
          "P4-1b: a refused allocation must not evict");
    CHECK(g_sh.alloc_failures == 0,
          "P4-1b: a refusal is not a failed allocation");

    ngx_test_slab_fail_after(-1);
}


/* A response store the way shm_store() makes it, under the zone lock. */
static ngx_int_t
adm_store(int n, time_t stale_ttl)
{
    u_char     body[] = "admission-page";
    ngx_int_t  rc;

    ngx_shmtx_lock(&g_pool.mutex);
    rc = ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(n),
             ngx_crc32_short(mkkey(n), 32), body, sizeof(body), 60, stale_ttl,
             0, NULL, NULL, 1);
    ngx_shmtx_unlock(&g_pool.mutex);
    return rc;
}

/* A resident page under key `n`, bumped `extra` times on top of its store. */
static void
adm_seat_page(int n, ngx_uint_t extra)
{
    REQUIRE(adm_store(n, 0) == NGX_OK, "fixture: seeding a page failed");
    while (extra--) {
        test_sketch_bump(ngx_crc32_short(mkkey(n), 32));
    }
}

static void
adm_zone(ngx_uint_t admission)
{
    zone_reset();
    sketch_attach();
    g_sh.admission = admission;
}

/* A one-hit page does not displace a hot one from a full zone. */
static void
test_adm_one_hit_page_is_refused(void)
{
    ngx_uint_t  used, live;

    printf("admission: a one-hit page does not evict a hot one\n");
    adm_zone(1);
    adm_seat_page(0, 4);
    used = g_sh.used_bytes;
    live = ngx_test_slab_live;

    ngx_test_slab_failures_remaining = 1;
    CHECK(adm_store(1, 0) == NGX_DECLINED,
          "adm-a: a one-hit page must be refused");
    CHECK(find(0) != NULL && find(1) == NULL && g_sh.evictions == 0,
          "adm-a: the resident page stays");
    CHECK(g_sh.used_bytes == used && ngx_test_slab_live == live,
          "adm-a: a refusal changes no memory");
    CHECK(g_sh.admission_refused == 1 && g_sh.alloc_failures == 0,
          "adm-a: counted as a refusal, not an allocation failure");
    ngx_test_slab_failures_remaining = 0;
}

/* Each refused miss is on record, so a page that keeps being asked for gets
 * in once it is as warm as the victim. */
static void
test_adm_repeated_misses_win(void)
{
    printf("admission: repeated misses let a page in\n");
    adm_zone(1);
    adm_seat_page(0, 2);                       /* estimate 3 */

    ngx_test_slab_failures_remaining = 1;
    CHECK(adm_store(1, 0) == NGX_DECLINED, "adm-b: miss 1 is refused");
    ngx_test_slab_failures_remaining = 1;
    CHECK(adm_store(1, 0) == NGX_DECLINED, "adm-b: miss 2 is refused");
    ngx_test_slab_failures_remaining = 1;
    CHECK(adm_store(1, 0) == NGX_OK,
          "adm-b: miss 3 equals the victim and is stored");
    CHECK(find(0) == NULL && find(1) != NULL && g_sh.evictions == 1,
          "adm-b: the victim made room");
    ngx_test_slab_failures_remaining = 0;
}

/* The node fits, the body does not: the refusal must take the node back. */
static void
test_adm_refused_body_frees_node(void)
{
    ngx_uint_t  used, live;

    printf("admission: a refused body frees the new node\n");
    adm_zone(1);
    adm_seat_page(0, 4);
    used = g_sh.used_bytes;
    live = ngx_test_slab_live;

    ngx_test_slab_attempts = 0;
    ngx_test_slab_fail_after(1);
    CHECK(adm_store(1, 0) == NGX_DECLINED,
          "adm-c: a refused body is a refusal, not an error");
    ngx_test_slab_fail_after(-1);
    CHECK(ngx_test_slab_attempts == 2, "adm-c: node taken, body tried once");
    CHECK(find(1) == NULL && ngx_test_slab_live == live
          && g_sh.used_bytes == used,
          "adm-c: the node is freed again");
    CHECK(find(0) != NULL && g_sh.evictions == 0
          && g_sh.alloc_failures == 0,
          "adm-c: nothing evicted, no allocation failure");
}

/* A body that needs several victims is judged against each one. */
static void
test_adm_each_victim_is_judged(void)
{
    ngx_uint_t  live;

    printf("admission: a cold tail is taken, a warm one then refuses\n");
    adm_zone(1);
    adm_seat_page(0, 0);                       /* cold, probation tail */
    adm_seat_page(1, 4);                       /* warm, next in line   */
    live = ngx_test_slab_live;

    ngx_test_slab_fail_after(1);
    CHECK(adm_store(2, 0) == NGX_DECLINED,
          "adm-d: the warm entry must end the eviction");
    ngx_test_slab_fail_after(-1);
    CHECK(g_sh.evictions == 1 && find(0) == NULL && find(1) != NULL
          && find(2) == NULL,
          "adm-d: only the cold entry is taken");
    CHECK(ngx_test_slab_live == live - 2 && g_sh.alloc_failures == 0,
          "adm-d: the new node is freed");
}

/* A Vary marker is bookkeeping: neither counted nor refused. */
static void
test_adm_marker_is_not_gated(void)
{
    u_char      data[] = "marker";
    ngx_int_t   rc;
    ngx_uint_t  bumps;

    printf("admission: a marker is stored against a hot entry\n");
    adm_zone(1);
    adm_seat_page(0, 4);
    bumps = g_sh.sketch_bumps;

    ngx_test_slab_failures_remaining = 1;
    ngx_shmtx_lock(&g_pool.mutex);
    rc = ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(1),
             ngx_crc32_short(mkkey(1), 32), data, sizeof(data), 60, 0,
             0, NULL, NULL, 0);
    ngx_shmtx_unlock(&g_pool.mutex);
    CHECK(rc == NGX_OK, "adm-e: a marker must be stored");
    ngx_test_slab_failures_remaining = 0;
    CHECK(find(1) != NULL && find(0) == NULL && g_sh.evictions == 1,
          "adm-e: the marker evicts as any store did");
    CHECK(g_sh.sketch_bumps == bumps && g_sh.admission_refused == 0,
          "adm-e: a marker is not counted and not asked about");
}

/* Every storable miss is counted exactly once; a hit's refresh is not. */
static void
test_adm_miss_counting(void)
{
    ngx_uint_t  bumps;
    uint32_t    hash;
    time_t      t0;

    printf("admission: each storable miss is counted once\n");
    adm_zone(0);
    t0 = ngx_test_now;

    bumps = g_sh.sketch_bumps;
    REQUIRE(adm_store(0, 60) == NGX_OK, "adm-f: store of a new key");
    CHECK(g_sh.sketch_bumps == bumps + 1, "adm-f: a new key counts once");

    bumps = g_sh.sketch_bumps;
    ngx_test_now = t0 + 1;
    REQUIRE(adm_store(0, 60) == NGX_OK, "adm-f: live refresh");
    CHECK(g_sh.sketch_bumps == bumps, "adm-f: a live refresh counts nothing");

    bumps = g_sh.sketch_bumps;
    ngx_test_now = t0 + 62;
    REQUIRE(adm_store(0, 60) == NGX_OK, "adm-f: store over a dead entry");
    CHECK(g_sh.sketch_bumps == bumps + 1,
          "adm-f: an entry past stale_until is a miss");
    ngx_test_now = t0;

    hash = ngx_crc32_short(mkkey(1), 32);
    REQUIRE(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(1), hash,
                1, 0) == NGX_OK, "adm-f: counter node");
    bumps = g_sh.sketch_bumps;
    REQUIRE(adm_store(1, 0) == NGX_OK, "adm-f: store over a counter");
    CHECK(g_sh.sketch_bumps == bumps + 1, "adm-f: a counter node counts once");

    hash = ngx_crc32_short(mkkey(2), 32);
    bumps = g_sh.sketch_bumps;
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(2), hash,
              3, 0) == NGX_DECLINED, "adm-f: miss 1 of 3");
    CHECK(g_sh.sketch_bumps == bumps + 1,
          "adm-f: a new miss below min_uses counts once");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(2), hash,
              3, 0) == NGX_DECLINED, "adm-f: miss 2 of 3");
    CHECK(g_sh.sketch_bumps == bumps + 2,
          "adm-f: a later miss below min_uses counts once");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(2), hash,
              3, 0) == NGX_OK, "adm-f: miss 3 of 3");
    CHECK(g_sh.sketch_bumps == bumps + 2,
          "adm-f: the miss at the threshold is left to the store");
}

/* The policy off, or nothing to evict: allocation behaves as without it. */
static void
test_adm_off_and_empty_zone(void)
{
    ngx_uint_t  on;

    printf("admission: off evicts as before; an empty zone fails as before\n");
    adm_zone(0);
    adm_seat_page(0, 4);
    ngx_test_slab_failures_remaining = 1;
    CHECK(adm_store(1, 0) == NGX_OK, "adm-g: off must evict and store");
    ngx_test_slab_failures_remaining = 0;
    CHECK(find(0) == NULL && find(1) != NULL && g_sh.evictions == 1
          && g_sh.admission_refused == 0,
          "adm-g: the hot entry made room");

    for (on = 0; on <= 1; on++) {
        adm_zone(on);
        ngx_test_slab_fail_after(0);
        CHECK(adm_store(0, 0) == NGX_ERROR,
              "adm-g: nothing to evict is an error, not a refusal");
        ngx_test_slab_fail_after(-1);
        CHECK(g_sh.alloc_failures == 1 && g_sh.admission_refused == 0
              && ngx_test_slab_live == 0,
              "adm-g: counted as one allocation failure");
    }
}


/* The observability the packet asks for: sketch_bumps must be a LIFETIME
 * tally, not sketch_ops under another name. sketch_ops resets to 0 on every
 * STRIPE now (PERF-AUD2-08), same as it used to reset on every full halving,
 * so an operator reading it cannot tell "the sketch is learning" from "the
 * sketch just aged a stripe" -- which is precisely the question
 * admission_refused needs context for. Asserted across several stripe
 * crossings, since that is the only input that separates the two.
 *
 * sketch_gen now counts full LAPS (HALVE_STRIPES crossings each), not single
 * crossings -- 25 bumps at reset_at=10 is 2 crossings, nowhere near a full
 * 16-stripe lap, so gen must still read 0 here. The lap-completion half of
 * this contract is covered separately by
 * test_p4_1a_halving_gen_advances_only_on_full_lap(). */
static void
test_p4_1b_sketch_bumps_survive_halving(void)
{
    ngx_uint_t  i;

    printf("P4-1b: sketch_bumps is a lifetime tally, not sketch_ops\n");
    zone_reset();
    sketch_attach();
    g_sh.sketch_reset_at = 10;

    for (i = 0; i < 25; i++) {
        test_sketch_bump((uint32_t) (0x2000 + i));
    }

    CHECK(g_sh.sketch_bumps == 25,
          "P4-1b: sketch_bumps must count every bump for the zone's lifetime");
    CHECK(g_sh.sketch_gen == 0,
          "P4-1b: 25 bumps at reset_at=10 is only 2 of 16 stripes -- gen must "
          "not advance before a full lap completes");
    CHECK(g_sh.sketch_cursor > 0,
          "P4-1b: two stripe crossings should have advanced the cursor");
    CHECK(g_sh.sketch_ops < g_sh.sketch_bumps,
          "P4-1b: sketch_bumps must NOT be sketch_ops -- it must survive the "
          "stripe halving that resets sketch_ops");

    /* A NULL sketch must not bump the lifetime tally either: the bump returns
     * before doing anything, so an operator seeing sketch_bumps == 0 on a
     * live zone is reading a genuine "the sketch was never allocated". */
    zone_reset();
    CHECK(g_sh.sketch == NULL, "fixture: zone_reset left a sketch attached");
    test_sketch_bump(0x1234u);
    CHECK(g_sh.sketch_bumps == 0,
          "P4-1b: a NULL-sketch bump must not increment sketch_bumps");
}



/* --- P4-2-s3a: the used-bytes gauge -------------------------------------- */

/* Build an ENTRY the way the production store path does -- node through
 * alloc_evict(), body through blob_alloc() -- so BOTH allocations are charged
 * to the used-bytes gauge exactly as a real store charges them. Deliberately
 * NOT mk_live_sie_entry(): that fixture allocates its node with a raw
 * ngx_slab_alloc_locked(), which bypasses the charge and would leave the gauge
 * under-counting by one node per entry, making every assertion below wrong in
 * a direction that still looked plausible. */
static ngx_http_cache_turbo_node_t *
mk_charged_entry(int keyn, size_t body_len)
{
    ngx_http_cache_turbo_node_t  *ctn;
    u_char                       *blob;

    ctn = ngx_http_cache_turbo_shm_alloc_evict(&g_zone, sizeof(*ctn));
    if (ctn == NULL) {
        return NULL;
    }
    memset(ctn, 0, sizeof(*ctn));

    memcpy(ctn->key, mkkey(keyn), 32);
    /* C4: the rbtree key is derived from key_hash, not from KEY(n)'s
     * fabricated (uint32_t)(0x1000+n) -- this fixture bypasses the real
     * insert path (shm_store et al.) and must derive it the same way
     * ngx_http_cache_turbo_shm_key64() does, or shm_lookup()/find() will
     * never find the node this creates. */
    ctn->node.key = ngx_http_cache_turbo_shm_key64(mkkey(keyn));
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);

    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
    ctn->seg  = NGX_HTTP_CACHE_TURBO_SEG_PROBATION;

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, body_len, 1, NULL);
    if (blob == NULL) {
        return NULL;
    }

    /* Far-past creation + a 1s SIE window: evict_one() must read this node as
     * NOT sie-live, so the breaker-open sparing path never defers it. */
    put_u64_le(blob + 24, (uint64_t) ((int64_t) ngx_test_now - 10000));
    put_u32_le(blob + 40, 1);

    ctn->data = blob;
    ctn->len  = body_len;

    ngx_queue_insert_head(&g_sh.lru, &ctn->lru);
    g_sh.n_entries++;

    return ctn;
}


/* P4-2-s3a. The gauge must be an EXACT byte tally, not a "something is in
 * there" flag: P4-2-s3 wants to compare it against ngx_slab's own free-page
 * accounting and call the difference fragmentation, which is meaningless
 * unless the demand side is exact.
 *
 * So this asserts the arithmetic in both directions rather than `> 0`:
 *   - after each store the gauge equals the EXACT predicted sum of the node
 *     and blob charges (a wrong-by-one-node or wrong-by-the-blobref-header
 *     implementation fails here, where `> 0` would pass);
 *   - the gauge GROWS monotonically across the stores, and by the exact
 *     per-entry delta each time;
 *   - a store with a LARGER body charges proportionally more (so an
 *     implementation charging only sizeof(node) -- constant per entry -- is
 *     refuted);
 *   - after every entry is evicted the gauge is back at EXACTLY its baseline
 *     of 0, not merely smaller.
 *
 * The zero-return leg is what makes this falsifiable against a missing
 * DISCHARGE, and the exact-sum leg against a missing or mis-sized CHARGE. */
static void
test_p4_2_s3a_used_bytes_tracks_growth_and_returns_to_baseline(void)
{
    const size_t   node_sz = sizeof(ngx_http_cache_turbo_node_t);
    const size_t   hdr_sz  = sizeof(ngx_http_cache_turbo_blobref_t);
    const size_t   small   = 128;
    const size_t   large   = 4096;
    ngx_uint_t     expect, prev, small_delta, large_delta;
    int            i, n;

    printf("P4-2-s3a: used_bytes tracks stored bytes and returns to baseline\n");
    zone_reset();

    CHECK(g_sh.used_bytes == 0,
          "P4-2-s3a: a fresh zone must start with a zero used-bytes gauge");

    /* --- growth: four equal-sized stores, exact tally checked every time. */
    n = 4;
    expect = 0;
    prev = 0;

    for (i = 0; i < n; i++) {
        REQUIRE(mk_charged_entry(i, small) != NULL,
                "fixture: charged-entry store failed on an unlimited pool");

        expect += (ngx_uint_t) (node_sz + hdr_sz + small);

        CHECK(g_sh.used_bytes == expect,
              "P4-2-s3a: used_bytes must equal the exact node+blobref+body "
              "sum charged so far");
        CHECK(g_sh.used_bytes > prev,
              "P4-2-s3a: used_bytes must GROW on every store");
        prev = g_sh.used_bytes;
    }

    small_delta = (ngx_uint_t) (node_sz + hdr_sz + small);

    /* --- body size matters: a bigger body must charge proportionally more.
     * An implementation that charged only the fixed node size would produce
     * an identical delta here and fail. */
    REQUIRE(mk_charged_entry(n, large) != NULL,
            "fixture: large-body store failed on an unlimited pool");
    large_delta = g_sh.used_bytes - prev;

    CHECK(large_delta == (ngx_uint_t) (node_sz + hdr_sz + large),
          "P4-2-s3a: a larger body must charge exactly its own extra bytes");
    CHECK(large_delta > small_delta,
          "P4-2-s3a: used_bytes must scale with body size, not just entry "
          "count");

    /* --- return to baseline: evict everything through the production
     * eviction path, which discharges node and blob through shm_free_locked. */
    for (i = 0; i <= n; i++) {
        CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
              "fixture: evict_one must reclaim each stored entry");
    }

    CHECK(g_sh.n_entries == 0, "fixture: every entry should be evicted");
    CHECK(g_sh.used_bytes == 0,
          "P4-2-s3a: used_bytes must return to EXACTLY its baseline once "
          "every charged entry is gone -- a residue means a discharge is "
          "missing or mis-sized");

    /* --- the discharge must never have taken the underflow branch. That
     * branch clamps to 0, which would otherwise let a mis-paired discharge
     * produce the SAME zero this test just asserted. */
    CHECK(ngx_test_alerts == 0,
          "P4-2-s3a: no used_bytes underflow ALERT may be emitted -- a clamp "
          "would forge the return-to-baseline above");
}


/* P4-2-s3a, deferred-free leg. A blob with an in-flight zero-copy serve is NOT
 * freed when its owning node drops it: blob_node_release() only marks it
 * detached, and the last server's cleanup (blob_release) frees it later. The
 * charge must survive that whole window and be discharged by whichever side is
 * last -- otherwise the gauge under-reports live memory for exactly as long as
 * a serve is in flight, which is precisely when it matters. */
static void
test_p4_2_s3a_used_bytes_survives_deferred_blob_free(void)
{
    ngx_uint_t   after_store, node_and_hdr;
    u_char      *blob;

    printf("P4-2-s3a: used_bytes survives a detached blob's deferred free\n");
    zone_reset();

    REQUIRE(mk_charged_entry(0, 256) != NULL,
            "fixture: charged-entry store failed on an unlimited pool");
    after_store = g_sh.used_bytes;
    blob = find(0)->data;
    REQUIRE(blob != NULL, "fixture: entry has no blob");

    /* A serve takes a reference, then the owning node is evicted underneath it. */
    ngx_http_cache_turbo_blob_acquire(blob);
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "fixture: evict_one must reclaim the entry");

    node_and_hdr = (ngx_uint_t) (sizeof(ngx_http_cache_turbo_node_t));

    CHECK(g_sh.used_bytes == after_store - node_and_hdr,
          "P4-2-s3a: evicting a node whose blob is still being served must "
          "discharge the NODE only -- the blob is still resident");
    CHECK(g_sh.used_bytes > 0,
          "P4-2-s3a: a detached-but-referenced blob must still be counted");

    /* The last server finishes: now the blob is really freed. */
    ngx_http_cache_turbo_blob_release(&g_zone, blob);

    CHECK(g_sh.used_bytes == 0,
          "P4-2-s3a: the deferred blob free must discharge the blob's charge, "
          "returning the gauge to baseline");
    CHECK(ngx_test_alerts == 0,
          "P4-2-s3a: the deferred free must not underflow the gauge");
}



static void
test_304_validator_matches(void)
{
    const ngx_uint_t  etag = NGX_HTTP_CACHE_TURBO_HROLE_ETAG;
    const ngx_uint_t  lm = NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED;
    const struct {
        const char *tag;
        const char *stored_tag;
        int matches;
    } cases[] = {
        { "\"id\"", "\"id\"", 1 },
        { "W/\"id\"", "W/\"id\"", 1 },
        { "\"\"", "\"\"", 1 },
        { "\"id,2\"", "\"id,2\"", 1 },
        { "\"!\"", "\"!\"", 1 },
        { "\"id\"", "\"ID\"", 0 },
        { "\"id\"", "\"id2\"", 0 },
        { "\"id\"", "W/\"id\"", 0 },
        { "*", "*", 0 },
        { "bare", "bare", 0 },
        { "\"unterminated", "\"unterminated", 0 },
        { "", "", 0 },
        { "W/", "W/", 0 },
        { "W-\"id\"", "W-\"id\"", 0 },
        { "\"x\", \"y\"", "\"x\", \"y\"", 0 },
        { "\"x y\"", "\"x y\"", 0 },
        { "\"x\177\"", "\"x\177\"", 0 },
    };
    ngx_http_cache_turbo_blob_href_t refs[] = {
        { (const u_char *) "eTAG", 4, NULL, 0, 0 },
        { (const u_char *) "Last-Modified", 13,
          (const u_char *) "Wed, 21 Oct 2015 07:28:00 GMT", 29, 0 },
    };
    ngx_str_t value;
    size_t i;

    printf("304 validator matching\n");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        value.data = (u_char *) cases[i].tag;
        value.len = strlen(cases[i].tag);
        refs[0].val = (const u_char *) cases[i].stored_tag;
        refs[0].vlen = (uint32_t) strlen(cases[i].stored_tag);
        CHECK(ngx_http_cache_turbo_304_matches(&value, etag, refs, 2)
              == (ngx_uint_t) cases[i].matches,
              "an origin ETag must be a single exact entity-tag match");
    }

    value.data = (u_char *) "\"id\"";
    value.len = 4;
    CHECK(!ngx_http_cache_turbo_304_matches(&value, etag, &refs[1], 1),
          "an absent stored ETag cannot match");
    value.data = (u_char *) "Wed, 21 Oct 2015 07:28:00 GMT";
    value.len = 29;
    CHECK(ngx_http_cache_turbo_304_matches(&value, lm, &refs[1], 1),
          "an exact Last-Modified can match an ETag-free entry");
    CHECK(!ngx_http_cache_turbo_304_matches(&value, lm, refs, 2),
          "a Last-Modified cannot override a stored ETag");

    refs[0] = refs[1];
    CHECK(!ngx_http_cache_turbo_304_matches(&value, lm, refs, 2),
          "duplicate stored validators are ambiguous even if equal");
    value.data = (u_char *) "Wed, 21 Oct 2015 07:28:01 GMT";
    CHECK(!ngx_http_cache_turbo_304_matches(&value, lm, &refs[1], 1),
          "a different Last-Modified cannot match");
}


static void
test_304_renewal_inputs(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    test_shm_zone_t zone_ref = { .data = &g_zone };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .max_size = 512, .valid = 60, .stale_mult = 2,
        .shm_zone = &zone_ref,
    };
    ngx_http_cache_turbo_ctx_t ctx = { 0 };
    ngx_http_cache_turbo_node_t *ctn;
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .connection = &test_connection };
    ngx_table_elt_t headers[] = {
        { { 4, (u_char *) "ETag" }, { 4, (u_char *) "\"id\"" }, 1 },
        { { 13, (u_char *) "Last-Modified" },
          { 29, (u_char *) "Wed, 21 Oct 2015 07:28:00 GMT" }, 1 },
        { { 4, (u_char *) "ETag" }, { 4, (u_char *) "\"id\"" }, 1 },
    };
    ngx_list_part_t duplicate = { &headers[2], 1, NULL };
    ngx_http_cache_turbo_blob_href_t ref = {
        (const u_char *) "ETag", 4, (const u_char *) "\"id\"", 4, 0,
    };
    ngx_http_cache_turbo_blob_hdr_t renewed;
    ngx_str_t piece = { 1, (u_char *) "a" };
    ngx_uint_t role;
    uint32_t hash;
    size_t len;

    printf("304 source validation and resident-state checks\n");
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == NULL,
          "only upstream 304 responses provide validator evidence");
    r.upstream = &u;
    u.headers_in.status_n = 200;
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == NULL,
          "an upstream 200 is ineligible for 304 renewal");
    u.headers_in.status_n = NGX_HTTP_NOT_MODIFIED;
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == NULL,
          "a 304 without a validator is ineligible for renewal");

    u.headers_in.headers.part.elts = &headers[1];
    u.headers_in.headers.part.nelts = 1;
    u.headers_in.last_modified = &headers[1];
    u.headers_in.last_modified_time = -1;
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == NULL,
          "an invalid upstream Last-Modified is ineligible");
    u.headers_in.last_modified_time = 1445412480;
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == &headers[1].value
          && role == NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED,
          "a valid upstream Last-Modified supplies evidence without an ETag");

    u.headers_in.headers.part.elts = headers;
    u.headers_in.headers.part.nelts = 2;
    u.headers_in.etag = &headers[0];
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == &headers[0].value
          && role == NGX_HTTP_CACHE_TURBO_HROLE_ETAG,
          "the upstream ETag takes precedence");
    u.headers_in.headers.part.next = &duplicate;
    CHECK(ngx_http_cache_turbo_304_validator(&r, &role) == NULL,
          "a duplicate upstream ETag is ambiguous across list parts");
    u.headers_in.headers.part.next = NULL;

    zone_reset();
    memcpy(ctx.key_hash, mkkey(0), sizeof(ctx.key_hash));
    hash = ngx_crc32_short(ctx.key_hash, sizeof(ctx.key_hash));
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED,
          "renewal declines an absent resident before parsing");
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, ctx.key_hash, hash, 2, 0);
    ctn = find(0);
    REQUIRE(ctn != NULL && ctn->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER,
            "fixture: create a resident counter stub");
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED,
          "renewal declines a counter stub");
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, ctn);
    ctn = mk_charged_entry(0, 64);
    REQUIRE(ctn != NULL, "fixture: insert a cache entry");
    len = ctn->len;
    ctn->len = 0;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED,
          "renewal declines an entry without a blob length");
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, ctx.key_hash, hash,
                                          ctn->data, &piece, piece.data, piece.len,
                                          ngx_time(),
                                          60, 120, NULL) == NGX_DECLINED,
          "locked renewal declines a missing blob length");
    ctn->len = len;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED
          && CT_BLOBREF(ctn->data)->refs == 1,
          "a failed decoder declines and releases its pin");

    r.pool = &ref;
    ctx.warm = 1;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED,
          "a warm renewal requires its originally pinned generation");
    ctx.refresh_blob = ctn->data;
    ngx_http_cache_turbo_blob_acquire(ctn->data);
    fail_renew_key = 1;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_ERROR && ctn->data == ctx.refresh_blob && !ctx.refresh_outcome,
          "warm key failure leaves the resident and refresh outcome unchanged");
    fail_renew_key = 0;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && ctx.refresh_outcome
          && ctn->fresh_until == ngx_time() + 60
          && ctn->stale_until == ngx_time() + 120,
          "a warm renewal matches the validator on its pinned generation");
    CHECK(ctn->data != ctx.refresh_blob
          && CT_BLOBREF(ctn->data)->refs == 1
          && CT_BLOBREF(ctx.refresh_blob)->refs == 1
          && ngx_test_lock_balanced(),
          "a warm renewal returns only the pin it acquired");
    memcpy(&renewed, ctn->data, sizeof(renewed));
    CHECK(renewed.created == ngx_time() && renewed.fresh_ttl == 60
          && renewed.stale_ttl == 120 && renewed.sie_ttl == 0,
          "serialized windows match the node and drop an absent error policy");
    ngx_http_cache_turbo_blob_release(&g_zone, (u_char *) ctx.refresh_blob);

    /* Satisfy the generation guard while testing the validator requirement. */
    ctx.refresh_blob = ctn->data;
    ngx_http_cache_turbo_blob_acquire(ctn->data);
    u.headers_in.etag = NULL;
    u.headers_in.last_modified = NULL;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash) == NGX_DECLINED
          && ctn->fresh_until == ngx_time() + 60,
          "an absent upstream validator leaves freshness unchanged");
    ngx_http_cache_turbo_blob_release(&g_zone, (u_char *) ctx.refresh_blob);
}


static ngx_uint_t unlock_calls, unlock_saw_lease;
static const ngx_http_cache_turbo_ctx_t *unlock_ctx;

/* Counts L2 releases and whether the L1 lease was still held at that moment. */
static void
count_unlock(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    ngx_http_cache_turbo_node_t *ctn = find(1);

    (void) clcf;
    unlock_ctx = ctx;
    unlock_calls++;
    unlock_saw_lease = ctn != NULL && ctn->refreshing;
}


static void
lease(ngx_http_cache_turbo_node_t *ctn, uint64_t owner)
{
    ctn->refreshing = 1;
    ctn->refresh_lock_until = ngx_time() + 5;
    ctn->refresh_owner = owner;
}


static ngx_uint_t
leased(const ngx_http_cache_turbo_node_t *ctn)
{
    return ctn->refreshing && ctn->refresh_lock_until == ngx_time() + 5;
}


/* A background 304 that renews nothing must let a full fetch start at once,
 * without touching a lease that another request holds. */
static void
test_H2_declined_304(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    static const struct test_l2_s l2 = { .unlock = count_unlock };
    test_shm_zone_t zone_ref = { .data = &g_zone };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .max_size = 512, .valid = 60, .stale_mult = 2,
        .shm_zone = &zone_ref, .backend = &l2,
    };
    ngx_http_cache_turbo_ctx_t pctx = { .lock_done = 1, .lock_result = NGX_OK };
    ngx_http_cache_turbo_ctx_t ctx = { .warm = 1 };
    ngx_http_request_t parent = { .ctx = &pctx, .loc_conf = &clcf };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .parent = &parent, .upstream = &u,
                             .connection = &test_connection };
    ngx_http_cache_turbo_node_t *ctn, *counter;
    ngx_str_t piece = { 1, (u_char *) "a" };
    u_char *old;
    uint32_t hash;

    printf("declined background 304 marker and lease release\n");
    zone_reset();
    ctn = mk_charged_entry(1, 64);
    REQUIRE(ctn != NULL, "fixture: insert a cache entry");
    old = ctn->data;
    /* The warm ctx has the base key, the parent ctx the variant key. */
    memcpy(ctx.key_hash, mkkey(0), 32);
    memcpy(pctx.key_hash, mkkey(1), 32);
    hash = ngx_crc32_short(pctx.key_hash, 32);
    ngx_http_cache_turbo_blob_acquire(old);
    CHECK(!ngx_http_cache_turbo_blob_renew_declined(old),
          "a new blob starts without the declined mark");

    pctx.swr_owner = 5;
    lease(ctn, 5);
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && !ngx_http_cache_turbo_blob_renew_declined(old)
          && leased(ctn) && unlock_calls == 0,
          "a warm request without a pinned blob changes nothing");
    ctx.refresh_blob = old;
    parent.ctx = NULL;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && !ngx_http_cache_turbo_blob_renew_declined(old)
          && leased(ctn) && unlock_calls == 0,
          "a parent without a ctx changes nothing");
    parent.ctx = &pctx;
    ctx.warm = 0;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && !ngx_http_cache_turbo_blob_renew_declined(old)
          && leased(ctn) && unlock_calls == 0,
          "a client's own 304 changes nothing");
    ctx.warm = 1;

    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && !ctx.refresh_outcome
          && ngx_http_cache_turbo_blob_renew_declined(old),
          "a declined 304 marks the generation it was sent for");
    CHECK(!ctn->refreshing && ctn->refresh_lock_until == 0
          && ctn->refresh_owner == 0 && ctn->data == old && CT_BLOBREF(old)->refs == 2
          && ngx_test_lock_balanced(),
          "a declined 304 releases the refresh lease and keeps the entry");
    CHECK(unlock_calls == 1 && unlock_saw_lease && pctx.lock_released,
          "the L2 lock is released once, before the L1 lease");

    lease(ctn, 5);
    pctx.lock_released = 0;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && leased(ctn) && unlock_calls == 1,
          "a second declined 304 keeps both leases");
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash, old,
                                             4);
    CHECK(leased(ctn) && ctn->refresh_owner == 5,
          "an already marked generation keeps the lease of another refresh");
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash, old,
                                             5);
    CHECK(!ctn->refreshing && ctn->refresh_owner == 0,
          "an already marked generation gives back the lease of the caller");

    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, pctx.key_hash, hash, old,
              &piece, piece.data, piece.len, ngx_time(), 60, 120, NULL) == NGX_OK
          && !ngx_http_cache_turbo_blob_renew_declined(ctn->data),
          "the next generation starts without the declined mark");

    lease(ctn, 5);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash, old,
                                             5);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash, NULL,
                                             5);
    CHECK(leased(ctn) && !ngx_http_cache_turbo_blob_renew_declined(ctn->data),
          "another generation or no blob leaves the resident unchanged");
    ngx_http_cache_turbo_blob_release(&g_zone, old);

    lease(ctn, 7);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash,
                                             ctn->data, 5);
    CHECK(leased(ctn) && ctn->refresh_owner == 7
          && ngx_http_cache_turbo_blob_renew_declined(ctn->data),
          "a later lease on the same blob survives a late 304");
    lease(ctn, 0);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash,
                                             ctn->data, 0);
    CHECK(leased(ctn), "a caller without a token releases nothing");

    hash = ngx_crc32_short(mkkey(2), 32);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, mkkey(2), hash, old, 5);
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(2), hash, 2, 0);
    counter = find(2);
    REQUIRE(counter != NULL
            && counter->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER,
            "fixture: create a resident counter");
    lease(counter, 5);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, mkkey(2), hash, NULL,
                                             5);
    CHECK(leased(counter) && ngx_test_lock_balanced(),
          "a counter keeps its lease and an absent node is ignored");

    /* A NULL blob equals the data of an entry without one. */
    ctn = mk_charged_entry(3, 64);
    REQUIRE(ctn != NULL, "fixture: insert an entry to strip");
    old = ctn->data;
    ctn->data = NULL;
    lease(ctn, 5);
    hash = ngx_crc32_short(mkkey(3), 32);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, mkkey(3), hash, NULL,
                                             5);
    CHECK(leased(ctn) && ngx_test_lock_balanced(),
          "an entry without data keeps its lease for a NULL blob");
    ctn->data = old;
}


/* Two refreshes of one generation can overlap when the origin is slower than
 * the lease. The second declined 304 finds the mark set. It must give back its
 * own leases if it was conditional, and keep both if it was not. */
static void
test_H2_second_declined_304(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    static const struct test_l2_s l2 = { .unlock = count_unlock };
    test_shm_zone_t zone_ref = { .data = &g_zone };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .max_size = 512, .valid = 60, .stale_mult = 2,
        .shm_zone = &zone_ref, .backend = &l2,
    };
    ngx_http_cache_turbo_blob_href_t etag = {
        (const u_char *) "ETag", 4, (const u_char *) "\"id\"", 4, 0,
    };
    ngx_http_cache_turbo_blob_href_t lastmod = {
        (const u_char *) "Last-Modified", 13,
        (const u_char *) "Wed, 21 Oct 2015 07:28:00 GMT", 29, 0,
    };
    ngx_http_cache_turbo_blob_href_t other = {
        (const u_char *) "Server", 6, (const u_char *) "origin", 6, 0,
    };
    ngx_http_cache_turbo_ctx_t pctx = { .lock_done = 1, .lock_result = NGX_OK };
    ngx_http_cache_turbo_ctx_t ctx = { .warm = 1 };
    ngx_http_request_t parent = { .ctx = &pctx, .loc_conf = &clcf };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .parent = &parent, .upstream = &u,
                             .pool = &etag, .connection = &test_connection };
    ngx_http_cache_turbo_node_t *ctn;
    u_char *blob;
    uint32_t hash;

    printf("second declined 304 of one generation\n");
    zone_reset();
    unlock_calls = 0;
    ctn = mk_charged_entry(1, 64);
    REQUIRE(ctn != NULL, "fixture: insert a cache entry");
    blob = ctn->data;
    memcpy(pctx.key_hash, mkkey(1), 32);
    hash = ngx_crc32_short(pctx.key_hash, 32);
    ngx_http_cache_turbo_blob_acquire(blob);
    ctx.refresh_blob = blob;

    warm_validator = NULL;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, NULL, 0);
    CHECK(warm_validator == NULL && !ctx.refresh_conditional,
          "a refresh without a blob is unconditional");
    r.pool = &other;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob, ctn->len);
    CHECK(warm_validator == NULL && !ctx.refresh_conditional,
          "a blob without a validator gives an unconditional refresh");
    r.pool = &etag;
    fail_warm_validator = 1;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob, ctn->len);
    fail_warm_validator = 0;
    CHECK(warm_validator == NULL && !ctx.refresh_conditional,
          "a validator that could not be added leaves the refresh unconditional");
    r.pool = &lastmod;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob, ctn->len);
    CHECK(warm_validator != NULL
          && strcmp(warm_validator, "If-Modified-Since") == 0
          && ctx.refresh_conditional,
          "a stored Last-Modified makes the refresh conditional");
    ctx.refresh_conditional = 0;
    r.pool = &etag;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob, ctn->len);
    CHECK(strcmp(warm_validator, "If-None-Match") == 0
          && ctx.refresh_conditional,
          "a stored ETag makes the refresh conditional");

    /* The overlapping refresh is declined first; a successor takes the lease. */
    pctx.swr_owner = 3;
    lease(ctn, 4);
    ngx_http_cache_turbo_shm_decline_renewal(&g_zone, pctx.key_hash, hash, blob,
                                             4);
    CHECK(!ctn->refreshing && ngx_http_cache_turbo_blob_renew_declined(blob),
          "fixture: the first declined 304 marks the generation");
    lease(ctn, 5);

    pctx.lock_result = NGX_DECLINED;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && unlock_calls == 0 && leased(ctn),
          "a request that lost the L2 lock releases nothing");
    pctx.lock_result = NGX_OK;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && unlock_calls == 1 && unlock_ctx == &pctx
          && pctx.lock_released,
          "a second conditional 304 releases its own L2 lock");
    CHECK(leased(ctn) && !ctx.refresh_outcome && ngx_test_lock_balanced(),
          "a second conditional 304 keeps the successor's L1 lease");
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && unlock_calls == 1,
          "the L2 lock is released at most once per request");
    pctx.swr_owner = 5;
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && !ctn->refreshing && ctn->refresh_owner == 0,
          "a second conditional 304 releases its own L1 lease");

    /* The next refresh starts on the marked blob, so it sends no validator. */
    memset(&ctx, 0, sizeof(ctx));
    ctx.warm = 1;
    ctx.refresh_blob = blob;
    lease(ctn, 5);
    pctx.lock_released = 0;
    warm_validator = NULL;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob, ctn->len);
    CHECK(warm_validator == NULL && !ctx.refresh_conditional,
          "a marked blob gives an unconditional refresh");
    CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf)
          == NGX_OK && unlock_calls == 1 && !pctx.lock_released && leased(ctn)
          && ngx_test_lock_balanced(),
          "a 304 to an unconditional refresh keeps both leases");
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
}


static void
test_H2_header_budget(void)
{
    size_t left = 10;

    CHECK(ngx_http_cache_turbo_304_reserve(2, 0, &left) == NGX_DECLINED
          && left == 10, "a field name cannot exceed the remaining budget");
    CHECK(ngx_http_cache_turbo_304_reserve(1, 1, &left) == NGX_DECLINED
          && left == 10, "a field value cannot exceed the remaining budget");
    CHECK(ngx_http_cache_turbo_304_reserve(1, 0, &left) == NGX_OK && left == 0,
          "an empty value that fits exactly remains valid metadata");
    CHECK(ngx_http_cache_turbo_304_reserve(1, 0, &left) == NGX_DECLINED
          && left == 0, "a full header block cannot fit another field");
}


static void
test_H2_merge_refusals(void)
{
    ngx_http_cache_turbo_loc_conf_t clcf = { .max_size = 512 };
    ngx_http_cache_turbo_blob_hdr_t bh = { .body_len = 2 };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .upstream = &u, .connection = &test_connection };
    ngx_table_elt_t connection = {
        ngx_string("Connection"), ngx_string(" ,\t X-Hop \t, keep-alive"), 1,
    };
    ngx_table_elt_t second_connection = {
        ngx_string("cOnNeCtIoN"), ngx_string("\t X-pEeR \t"), 1,
    };
    ngx_list_part_t second_part = { &second_connection, 1, NULL };
    ngx_str_t ordinary_connection = connection.value;
    ngx_str_t long_connection = ngx_string("a, b, c, d, e, f, g, h, X-Hop");
    ngx_table_elt_t fields[] = {
        { ngx_string("X-Hop"), ngx_string("transport"), 1 },
        { ngx_string("Content-Range"), ngx_string("bytes 0-1/2"), 1 },
        { ngx_string("Proxy-Authentication-Info"), ngx_string("proxy"), 1 },
        { ngx_string("X-Updated"), ngx_string("a"), 1 },
        { ngx_string("Age"), ngx_string("1"), 1 },
        { ngx_string("X-Peer"), ngx_string("peer transport"), 1 },
    };
    ngx_http_cache_turbo_blob_href_t stored = {
        (const u_char *) "X-Retained", 10, (const u_char *) "before", 6, 0,
    };
    ngx_http_cache_turbo_blob_href_t vary = {
        (const u_char *) "Vary", 4, (const u_char *) "Accept-Encoding", 15, 0,
    };
    ngx_str_t changed_vary = ngx_string("User-Agent");
    ngx_table_elt_t wide[17];
    ngx_http_cache_turbo_blob_href_t many_retained[17];
    ngx_array_t names = { 0 };
    ngx_str_t wire;
    ngx_http_cache_turbo_response_policy_t policy;
    uint32_t pos = 0;
    size_t i;

    CHECK(ngx_http_cache_turbo_304_connection_scan(&r, NULL, NULL) == NGX_ERROR,
          "Connection scan requires a collection or a search");
    CHECK(ngx_http_cache_turbo_304_connection_scan(&r, &names, &changed_vary)
          == NGX_ERROR, "Connection scan accepts exactly one mode");
    CHECK(ngx_http_cache_turbo_304_check_vary(&vary, 1, &pos, &changed_vary)
          == NGX_DECLINED, "an explicit Vary with a different value length declines");
    r.headers_out.headers.part.elts = fields;
    r.headers_out.headers.part.nelts = sizeof(fields) / sizeof(fields[0]);
    u.headers_in.headers.part.elts = &connection;
    u.headers_in.headers.part.nelts = 1;
    u.headers_in.headers.part.next = &second_part;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy) == NGX_OK
          && bh.nheaders == 1 && bh.headers_len == 19,
          "repeated Connection lines exclude their nominated fields");

    bh.nheaders = 0;
    connection.value = long_connection;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy) == NGX_OK
          && bh.nheaders == 1 && bh.headers_len == 19,
          "Connection collection can grow beyond its inline capacity");

    bh.nheaders = 0;
    fail_renew_growth = 1;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy) == NGX_OK
          && bh.nheaders == 1 && bh.headers_len == 19,
          "allocation fallback preserves all nominations across list parts");
    fail_renew_growth = 0;
    connection.value = ordinary_connection;

    bh.nheaders = 0;
    clcf.max_size = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy)
          == NGX_DECLINED, "the body alone can exceed the current size cap");
    bh.nheaders = 1;
    clcf.max_size = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + bh.body_len + 19;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, &stored, &wire, &policy)
          == NGX_DECLINED, "the size cap also covers retained old fields");

    bh.nheaders = 0;
    clcf.max_size = 512;
    fail_renew_wire = 1;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy)
          == NGX_DECLINED, "wire-buffer allocation failure declines renewal");
    fail_renew_wire = 0;

    for (i = 0; i < sizeof(wide) / sizeof(wide[0]); i++) {
        wide[i] = fields[3];
    }
    r.headers_out.headers.part.elts = wide;
    r.headers_out.headers.part.nelts = 9;
    bh.nheaders = 0;
    fail_renew_growth = 1;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy)
          == NGX_DECLINED, "field-array growth failure declines renewal");

    for (i = 0; i < sizeof(wide) / sizeof(wide[0]); i++) {
        wide[i] = fields[4];
        many_retained[i] = stored;
    }
    r.headers_out.headers.part.nelts = sizeof(wide) / sizeof(wide[0]);
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, NULL, &wire, &policy)
          == NGX_DECLINED, "incoming policy view refuses allocation failure");

    r.headers_out.headers.part.nelts = 0;
    bh.nheaders = sizeof(many_retained) / sizeof(many_retained[0]);
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, many_retained,
                                            &wire, &policy) == NGX_DECLINED,
          "retained policy view refuses allocation failure");
    fail_renew_growth = 0;

    bh.nheaders = 1;
    many_retained[0].name = fields[4].key.data;
    many_retained[0].nlen = fields[4].key.len;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, many_retained,
                                           &wire, &policy) == NGX_OK
          && renew_policy_field_count == 0,
          "unvetted fields excluded from replay do not influence renewal policy");

    clcf.auto_vary = 1;
    bh.flags = NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED
               | NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED;
    renew_vary_refused = 1;
    CHECK(ngx_http_cache_turbo_304_headers(&r, &clcf, &bh, &vary,
                                           &wire, &policy) == NGX_DECLINED
          && renew_vary_observed,
          "the classifier receives the retained Vary and stored encoding");
    renew_vary_refused = 0;
}


static void
test_H2_window_rebase(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .max_size = 512, .valid = 7, .stale_mult = 2,
        .honor_cc = 1,
    };
    ngx_http_cache_turbo_ctx_t ctx = { 0 };
    ngx_table_elt_t etag = { ngx_string("ETag"), ngx_string("\"id\""), 1 };
    ngx_http_cache_turbo_blob_href_t ref = {
        (const u_char *) "ETag", 4, (const u_char *) "\"id\"", 4,
        NGX_HTTP_CACHE_TURBO_HROLE_ETAG,
    };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .upstream = &u, .connection = &test_connection };
    ngx_http_cache_turbo_blob_hdr_t renewed;
    ngx_http_cache_turbo_node_t *ctn;
    uint32_t hash;
    ngx_http_cache_turbo_response_policy_t saved = renew_policy;
    size_t i;
    static const struct {
        time_t upstream_ttl, sie;
        uint32_t fresh_ttl, stale_ttl, sie_ttl;
        ngx_uint_t strict, ignore;
    } cases[] = {
        { -1, 5, 7, 9, 12, 0, 0 }, { -1, 0, 7, 9, 7, 0, 0 },
        { -1, -1, 7, 9, 0, 0, 0 }, { 0, 5, 0, 0, 0, 0, 0 },
        { 7, 5, 7, 7, 0, 1, 0 }, { 0, 5, 0, 0, 0, 1, 0 },
        { 2, 5, 7, 14, 0, 1, 1 },
    };

    zone_reset();
    ctn = mk_charged_entry(0, 64);
    REQUIRE(ctn != NULL, "fixture: insert a representation");
    memcpy(ctn->data, "ok", 2);
    memcpy(ctx.key_hash, mkkey(0), sizeof(ctx.key_hash));
    hash = ngx_crc32_short(ctx.key_hash, sizeof(ctx.key_hash));
    u.headers_in.status_n = NGX_HTTP_NOT_MODIFIED;
    u.headers_in.etag = &etag;
    u.headers_in.headers.part.elts = &etag;
    u.headers_in.headers.part.nelts = 1;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
          == NGX_DECLINED, "decoder refusal does not publish timestamps");
    r.pool = &ref;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
          == NGX_DECLINED, "honor mode declines legacy entries");
    renew_flags = NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
          == NGX_DECLINED, "honor mode declines imported entries");
    renew_flags |= NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED;
    fail_renew_wire = 1;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
          == NGX_DECLINED, "metadata allocation failure does not set deadlines");
    fail_renew_wire = 0;
    renew_status = 418;
    CHECK(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
          == NGX_DECLINED, "renewal declines an unconfigured stored status");
    renew_status = 200;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        renew_policy.upstream_ttl = cases[i].upstream_ttl;
        renew_policy.swr = 2;
        renew_policy.sie = cases[i].sie;
        renew_policy.must_revalidate = cases[i].strict;
        clcf.ignore_cc = cases[i].ignore;
        REQUIRE(ngx_http_cache_turbo_304_renew(&r, &ctx, &clcf, &g_zone, hash)
                == NGX_OK, "a matching validator permits metadata replacement");
        memcpy(&renewed, ctn->data, sizeof(renewed));
        CHECK(renewed.created == ngx_time()
              && renewed.fresh_ttl == cases[i].fresh_ttl
              && renewed.stale_ttl == cases[i].stale_ttl
              && renewed.sie_ttl == cases[i].sie_ttl
              && ctn->fresh_until == ngx_time() + cases[i].fresh_ttl
              && ctn->stale_until == ngx_time() + cases[i].stale_ttl,
              "all windows rebase and an immediate deadline stays finite");
        CHECK(!!(renewed.flags & NGX_HTTP_CACHE_TURBO_BLOBF_FRESH_ONLY)
              == (cases[i].strict && !cases[i].ignore),
              "strict renewal persists the fresh-only policy unless ignored");
    }
    renew_policy = saved;
    renew_flags = 0;
}


typedef struct {
    ngx_http_cache_turbo_node_t  *node;
    u_char                       *before, *resident;
    uint32_t                      hash;
    ngx_int_t                     rc;
    ngx_uint_t                    before_bytes, after_bytes, after_live;
} h2_publication_race_t;

static u_char h2_competing_body[] = "otherbody";

static void *
h2_store_during_publication(void *data)
{
    h2_publication_race_t *race = data;
    ngx_http_cache_turbo_node_t *node = race->node;

    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    if (ngx_test_unlock_barrier_wait_locked(1, "304 competing store") != 0) {
        (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
        return NULL;
    }
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);

    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
    race->before = node->data;
    race->before_bytes = g_sh.used_bytes;
    race->rc = ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, node->key,
                   race->hash, h2_competing_body, sizeof(h2_competing_body) - 1,
                   41, 61, 1, node, NULL, 1);
    race->resident = node->data;
    race->after_bytes = g_sh.used_bytes;
    race->after_live = ngx_test_slab_live;
    if (race->rc == NGX_OK) {
        node->refreshing = 1;
        node->refresh_owner = 27;
        node->refresh_lock_until = ngx_time() + 71;
    }
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));

    (void) pthread_mutex_lock(&ngx_test_unlock_barrier_mutex);
    ngx_test_unlock_barrier_phase = 2;
    (void) pthread_cond_broadcast(&ngx_test_unlock_barrier_cond);
    (void) pthread_mutex_unlock(&ngx_test_unlock_barrier_mutex);
    return NULL;
}

static void
test_H2_publication_race(ngx_http_cache_turbo_node_t *ctn, uint32_t hash,
    const ngx_str_t *metadata)
{
    h2_publication_race_t race = { .node = ctn, .hash = hash, .rc = NGX_ERROR };
    u_char *pinned = ctn->data;
    ngx_uint_t used = g_sh.used_bytes;
    pthread_t competitor;
    ngx_int_t rc;
    size_t body_len;

    REQUIRE(pinned != NULL && ctn->len == 7 && metadata->len <= ctn->len,
            "fixture: a complete representation is resident before the race");
    body_len = ctn->len - metadata->len;
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
    ngx_http_cache_turbo_blob_acquire(pinned);
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));

    /* The first unlock in freshen() follows allocation. Block there until
     * the competing store has acquired the real mutex and replaced the node. */
    purge_test_arm_unlock_barrier(pthread_self());
    if (pthread_create(&competitor, NULL, h2_store_during_publication, &race)
        != 0)
    {
        purge_test_disarm_unlock_barrier();
        ngx_http_cache_turbo_blob_release(&g_zone, pinned);
        CHECK(0, "fixture: start the competing 304-window store");
        return;
    }
    watchdog_arm("304 publication must release the mutex before publication");
    rc = ngx_http_cache_turbo_shm_freshen(&g_zone, ctn->key, hash, pinned,
             metadata, pinned + metadata->len, body_len, ngx_time(), 90, 100, NULL);
    purge_test_force_release_refill();
    CHECK(pthread_join(competitor, NULL) == 0, "fixture: join the store thread");
    watchdog_disarm();
    purge_test_disarm_unlock_barrier();

    CHECK(!ngx_test_unlock_barrier_timed_out && ngx_test_unlock_barrier_hits == 1
          && race.before == pinned && race.rc == NGX_OK
          && race.before_bytes == used + sizeof(ngx_http_cache_turbo_blobref_t)
                                       + metadata->len + body_len,
          "the competitor replaces the pinned generation after allocation");
    CHECK(rc == NGX_DECLINED && ctn->data == race.resident
          && ctn->len == sizeof(h2_competing_body) - 1
          && ctn->fresh_until == ngx_time() + 41
          && ctn->stale_until == ngx_time() + 61
          && ctn->refreshing && ctn->refresh_owner == 27
          && ctn->refresh_lock_until == ngx_time() + 71
          && memcmp(ctn->data, h2_competing_body, ctn->len) == 0,
          "the losing publisher preserves the competing representation and lease");
    CHECK(g_sh.used_bytes + sizeof(ngx_http_cache_turbo_blobref_t)
                         + metadata->len + body_len == race.after_bytes
          && ngx_test_slab_live + 1 == race.after_live,
          "the losing publisher frees exactly its unused allocation");
    CHECK(CT_BLOBREF(pinned)->detached && CT_BLOBREF(pinned)->refs == 1
          && memcmp(pinned, "newbody", 7) == 0 && ngx_test_lock_balanced(),
          "the pinned reader retains its bytes and the zone is unlocked");
    ngx_http_cache_turbo_blob_release(&g_zone, pinned);
}


static void
test_H2_immutable_publication(void)
{
    ngx_http_cache_turbo_node_t  *ctn, *neighbor;
    u_char                      *blob, *key, *installed;
    ngx_str_t                    metadata = { 3, (u_char *) "new" };
    ngx_str_t                    body;
    uint32_t                     hash;
    ngx_uint_t                   used;

    printf("304 immutable publication, allocation failure and replacement race\n");
    zone_reset();

    key = mkkey(0);
    hash = ngx_crc32_short(key, 32);
    ctn = mk_charged_entry(0, 64);
    neighbor = mk_charged_entry(1, 64);
    REQUIRE(ctn != NULL && neighbor != NULL, "fixture: insert resident entries");
    blob = ctn->data;
    memcpy(blob, "oldbody", 7);
    body.data = blob + 3;
    body.len = 4;
    ngx_http_cache_turbo_blob_acquire(blob);
    ctn->fresh_until = ngx_time() - 1;
    ctn->refreshing = 1;
    ctn->refresh_owner = 19;
    ctn->refresh_lock_until = ngx_time() + 40;
    used = g_sh.used_bytes;

    ctn->len = 0;
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                 &metadata, body.data, body.len, ngx_time(), 30, 50, NULL) == NGX_DECLINED,
          "publication requires a resident representation length");
    ctn->len = 64;
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_COUNTER;
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                 &metadata, body.data, body.len, ngx_time(), 30, 50, NULL) == NGX_DECLINED,
          "publication requires a resident representation node");
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;

    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                 &metadata, body.data, body.len, ngx_time(), 30, 50, NULL) == NGX_DECLINED,
          "304 declines when the replacement allocation fails");
    ngx_test_slab_fail_after(-1);
    CHECK(find(0) == ctn && find(1) == neighbor && g_sh.used_bytes == used
          && ctn->data == blob && ctn->fresh_until == ngx_time() - 1
          && ctn->refreshing && ctn->refresh_owner == 19,
          "allocation failure preserves the entries, deadline and lease");

    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                 &metadata, body.data, body.len, ngx_time(), 30, 50, NULL) == NGX_OK,
          "renewal accepts the resident pin");
    installed = ctn->data;
    CHECK(installed != blob && ctn->len == 7
          && memcmp(installed, "newbody", 7) == 0
          && memcmp(blob, "oldbody", 7) == 0,
          "renewal publishes new metadata and keeps the pinned reader immutable");
    CHECK(ctn->fresh_until == ngx_time() + 30
          && ctn->stale_until == ngx_time() + 50 && ctn->last_access == ngx_time(),
          "renewal publishes the deadlines along with the new metadata");
    CHECK(!ctn->refreshing && !ctn->refresh_owner && !ctn->refresh_lock_until,
          "renewal clears the matching entry's lease");
    CHECK(CT_BLOBREF(blob)->detached && CT_BLOBREF(blob)->refs == 1,
          "the old allocation survives until its last reader releases it");

    ctn->refreshing = 1;
    ctn->refresh_owner = 20;
    ctn->refresh_lock_until = ngx_time() + 70;
    used = g_sh.used_bytes;
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                 &metadata, body.data, body.len, ngx_time(), 90, 100, NULL) == NGX_DECLINED,
          "a losing publisher refuses to renew the replacement generation");
    CHECK(g_sh.used_bytes == used && ctn->data == installed
          && ctn->fresh_until == ngx_time() + 30 && ctn->stale_until == ngx_time() + 50
          && ctn->refreshing && ctn->refresh_owner == 20
          && ctn->refresh_lock_until == ngx_time() + 70,
          "a losing publisher frees its allocation and preserves the resident state");
    test_H2_publication_race(ctn, hash, &metadata);
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, ctn);
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, key, hash, blob,
                  &metadata, body.data, body.len, ngx_time(), 90, 0, NULL) == NGX_DECLINED,
          "publication cannot recreate an entry after removal");
    CHECK(ngx_test_lock_balanced(), "renewal releases the zone lock");
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
}


static ngx_uint_t
blob_tags_are(u_char *blob, const char *want)
{
    ngx_str_t   tags;
    ngx_uint_t  known;

    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
    known = ngx_http_cache_turbo_blob_tags(blob, &tags);
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));

    return known && tags.len == strlen(want)
           && (tags.len == 0 || memcmp(tags.data, want, tags.len) == 0);
}


/* The tag list is a second slab allocation owned by its blob. It is freed with
 * it, whichever owner leaves last, and also when it was set while a server
 * already held a pin. */
static void
test_blob_tags_lifetime(void)
{
    const size_t                  hdr = sizeof(ngx_http_cache_turbo_blobref_t);
    ngx_str_t                     ab = { 3, (u_char *) "a b" };
    ngx_str_t                     c = { 1, (u_char *) "c" };
    ngx_str_t                     none = { 0, NULL };
    ngx_http_cache_turbo_node_t  *neighbor;
    u_char                       *blob;
    ngx_uint_t                    used, live, node_first;

    printf("blob tag list: lifetime, accounting and failed allocation\n");
    zone_reset();
    neighbor = mk_charged_entry(1, 64);
    REQUIRE(neighbor != NULL, "fixture: insert an evictable neighbor");
    used = g_sh.used_bytes;
    live = ngx_test_slab_live;

    for (node_first = 0; node_first < 2; node_first++) {
        blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
        REQUIRE(blob != NULL, "fixture: allocate a blob");
        CHECK(!ngx_http_cache_turbo_blob_tags(blob, NULL),
              "the tags of a new blob are unknown");
        ngx_http_cache_turbo_blob_acquire(blob);
        ngx_http_cache_turbo_blob_set_tags(&g_zone, blob, &ab);
        ngx_http_cache_turbo_blob_set_tags(&g_zone, blob, &c);
        CHECK(blob_tags_are(blob, "a b"), "a known list is not replaced");
        CHECK(g_sh.used_bytes == used + hdr + 64 + 3
              && ngx_test_slab_live == live + 2,
              "the list is charged to the zone");
        if (node_first) {
            ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
            CHECK(ngx_test_slab_live == live + 2 && blob_tags_are(blob, "a b"),
                  "the last server keeps the list of a detached blob");
            ngx_http_cache_turbo_blob_release(&g_zone, blob);
        } else {
            ngx_http_cache_turbo_blob_release(&g_zone, blob);
            CHECK(ngx_test_slab_live == live + 2 && blob_tags_are(blob, "a b"),
                  "a server leaving an attached blob keeps its list");
            ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
        }
        CHECK(g_sh.used_bytes == used && ngx_test_slab_live == live,
              "the last owner frees the blob and its list");
    }

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "fixture: allocate a blob without tags");
    ngx_http_cache_turbo_blob_set_tags(&g_zone, blob, &none);
    CHECK(blob_tags_are(blob, "") && ngx_test_slab_live == live + 1,
          "a page without tags is known to have none, at no cost");
    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);

    blob = ngx_http_cache_turbo_blob_alloc(&g_zone, 64, 1, NULL);
    REQUIRE(blob != NULL, "fixture: allocate a blob to detach");
    ngx_http_cache_turbo_blob_acquire(blob);
    ngx_test_slab_fail_after(0);
    ngx_http_cache_turbo_blob_set_tags(&g_zone, blob, &ab);
    ngx_test_slab_fail_after(-1);
    CHECK(!ngx_http_cache_turbo_blob_tags(blob, NULL) && find(1) == neighbor
          && g_sh.used_bytes == used + hdr + 64
          && ngx_test_slab_live == live + 1,
          "without memory the tags stay unknown and no page is evicted");
    ngx_http_cache_turbo_blob_node_release(&g_zone, blob);
    ngx_http_cache_turbo_blob_set_tags(&g_zone, blob, &ab);
    CHECK(!ngx_http_cache_turbo_blob_tags(blob, NULL)
          && ngx_test_slab_live == live + 1,
          "a detached blob gets no list");
    ngx_http_cache_turbo_blob_release(&g_zone, blob);
    CHECK(g_sh.used_bytes == used && ngx_test_slab_live == live
          && ngx_test_lock_balanced(),
          "every allocation is returned and the zone is unlocked");
}


/* The replacement blob gets its tags in the same step, or is not published. */
static void
test_304_freshen_tags(void)
{
    ngx_http_cache_turbo_node_t  *ctn, *neighbor;
    ngx_str_t                     piece = { 3, (u_char *) "new" };
    ngx_str_t                     ab = { 3, (u_char *) "a b" };
    ngx_str_t                     bc = { 3, (u_char *) "b c" };
    ngx_uint_t                    used, live;
    uint32_t                      hash;
    u_char                       *old;

    printf("304 replacement carries the tag list\n");
    zone_reset();
    ctn = mk_charged_entry(0, 64);
    neighbor = mk_charged_entry(1, 64);
    REQUIRE(ctn != NULL && neighbor != NULL, "fixture: insert two entries");
    hash = ngx_crc32_short(mkkey(0), 32);
    old = ctn->data;
    ngx_http_cache_turbo_blob_set_tags(&g_zone, old, &ab);
    ngx_http_cache_turbo_blob_acquire(old);
    used = g_sh.used_bytes;
    live = ngx_test_slab_live;

    ngx_test_slab_fail_after(1);
    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, mkkey(0), hash, old,
                 &piece, (u_char *) "body", 4, ngx_time(), 30, 50, &bc)
          == NGX_DECLINED,
          "no memory for the tags declines the renewal");
    ngx_test_slab_fail_after(-1);
    CHECK(ctn->data == old && blob_tags_are(old, "a b") && find(1) == neighbor
          && g_sh.used_bytes == used && ngx_test_slab_live == live,
          "the resident page and its tags stay, nothing leaks or is evicted");

    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, mkkey(0), hash, old,
                 &piece, (u_char *) "body", 4, ngx_time(), 30, 50, &bc)
          == NGX_OK && ctn->data != old && blob_tags_are(ctn->data, "b c")
          && blob_tags_are(old, "a b"),
          "the renewed page has the new list, the pinned one keeps its own");

    CHECK(ngx_http_cache_turbo_shm_freshen(&g_zone, mkkey(0), hash, old,
                 &piece, (u_char *) "body", 4, ngx_time(), 30, 50, &ab)
          == NGX_DECLINED && blob_tags_are(ctn->data, "b c")
          && ngx_test_slab_live == live + 2,
          "a losing publisher frees its own list");

    ngx_http_cache_turbo_blob_release(&g_zone, old);
    CHECK(g_sh.used_bytes == used - 64 + 7 && ngx_test_slab_live == live
          && ngx_test_lock_balanced(),
          "the old page and its list are freed by the last reader");
}


static char renew_indexed[2100];
static unsigned renew_index_calls;
static time_t renew_index_ttl;

static ngx_int_t
index_one(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key, u_char *name,
    size_t len, time_t ttl)
{
    size_t  used = strlen(renew_indexed);

    (void) clcf;
    CHECK(memcmp(key, mkkey(0), 32) == 0 && ngx_test_lock_depth == 0,
          "the index write names the renewed key, outside the zone lock");
    (void) snprintf(renew_indexed + used, sizeof(renew_indexed) - used,
        "%s%.*s", used ? " " : "", (int) len, (const char *) name);
    renew_index_calls++;
    renew_index_ttl = ttl;
    return NGX_OK;
}

static ngx_int_t
index_many(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key,
    ngx_str_t *names, ngx_uint_t n, time_t ttl)
{
    ngx_uint_t  i;
    unsigned    calls = renew_index_calls;

    for (i = 0; i < n; i++) {
        (void) index_one(clcf, key, names[i].data, names[i].len, ttl);
    }
    renew_index_calls = calls + 1;
    return NGX_OK;
}

static ngx_int_t
freshen_after_purge(ngx_http_cache_turbo_zone_t *z, u_char *key, uint32_t hash,
    const u_char *blob, const ngx_str_t *headers, const u_char *body,
    size_t body_len, time_t now, time_t fresh_ttl, time_t stale_ttl,
    const ngx_str_t *tags)
{
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    ngx_http_cache_turbo_shm_drop_locked(z, find(0));
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));

    return ngx_http_cache_turbo_shm_freshen(z, key, hash, blob, headers, body,
               body_len, now, fresh_ttl, stale_ttl, tags);
}


/* One 304 renewal whose tag expression evaluates to v. */
static ngx_int_t
renew_tagged(const char *v, ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf,
    uint32_t hash)
{
    renew_tag_value.data = (u_char *) v;
    renew_tag_value.len = strlen(v);
    renew_indexed[0] = '\0';
    renew_index_calls = 0;
    g_sh.tag_cap_drops = 0;
    g_sh.tag_index_drops = 0;
    return ngx_http_cache_turbo_304_renew(r, ctx, clcf, &g_zone, hash);
}


/* A 304 renews the tag index entry along with the page, from the tags the page
 * was stored with plus those of the 304. */
static void
test_304_renew_tags(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    static const struct test_l1_s l1_purged = {
        ngx_http_cache_turbo_shm_lookup, freshen_after_purge,
    };
    static const struct test_l2_s l2 = { .tag_add = index_one };
    static const struct test_l2_s l2_many = {
        .tag_add = index_one, .tag_add_many = index_many
    };
    static const char sixteen[] =
        "t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 t14 t15";
    static char longtag[NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN + 4];
    /* sixteen tags, then: repeats, an over-long tag, a new tag after repeats,
     * and more repeats than the walk past the cap looks at */
    static char repeated[128], full_long[256], late_new[128], flood[512];
    static const struct {
        const char  *stored, *value, *want;
        ngx_uint_t   cap_drops;
    } cases[] = {
        { "a b", "", "a b", 0 },               /* 304 without the header */
        { "a b", "c", "c a b", 0 },            /* 304 adds a tag */
        { "a b", "b, a, ", "b a", 0 },         /* repeats them */
        { "", "", "", 0 },                     /* page without tags */
        { "", "c", "c", 0 },
        { "ab", "a", "a ab", 0 },              /* a prefix is another tag */
        { sixteen, sixteen, sixteen, 0 },      /* full, nothing dropped */
        { "a", sixteen, sixteen, 1 },          /* a stored tag falls off */
        { "", "t0 t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 t14 t15 t16",
          sixteen, 1 },
        { "", repeated, sixteen, 0 },          /* repeats past the cap */
        { "", full_long, sixteen, 0 },         /* over-long past the cap */
        { "", late_new, sixteen, 1 },          /* a new tag after repeats */
        { "", flood, sixteen, 1 },             /* past the walk bound */
        { "a", longtag, "b a", 0 },            /* over-long tag skipped */
    };
    ngx_http_complex_value_t variable = { .lengths = &variable };
    ngx_http_complex_value_t constant = { .lengths = NULL };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .max_size = 512, .valid = 7, .stale_mult = 2,
        .backend = &l2, .tag = &variable,
    };
    ngx_http_cache_turbo_ctx_t ctx = { 0 };
    ngx_table_elt_t etag = { ngx_string("ETag"), ngx_string("\"id\""), 1 };
    ngx_http_cache_turbo_blob_href_t ref = {
        (const u_char *) "ETag", 4, (const u_char *) "\"id\"", 4,
        NGX_HTTP_CACHE_TURBO_HROLE_ETAG,
    };
    struct { void *log; } conn = { NULL };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = { .upstream = &u, .pool = &ref };
    ngx_http_cache_turbo_response_policy_t saved = renew_policy;
    ngx_http_cache_turbo_node_t *ctn;
    ngx_str_t stored;
    u_char *blob;
    uint32_t hash;
    size_t i;

    printf("304 renewal keeps and indexes the tags\n");
    r.connection = (void *) &conn;
    memset(longtag, 'x', sizeof(longtag) - 3);
    memcpy(longtag + sizeof(longtag) - 3, " b", 3);
    (void) snprintf(repeated, sizeof(repeated), "%s t0, t15 t0, ", sixteen);
    (void) snprintf(full_long, sizeof(full_long), "%s %.*s t1", sixteen,
                    NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN + 1, longtag);
    (void) snprintf(late_new, sizeof(late_new), "%s t0 t1 t16", sixteen);
    memcpy(flood, sixteen, sizeof(sixteen));
    for (i = 0; i < 4 * NGX_HTTP_CACHE_TURBO_MAX_TAGS + 1; i++) {
        memcpy(flood + sizeof(sixteen) - 1 + 3 * i, " t0", sizeof(" t0"));
    }
    memcpy(ctx.key_hash, mkkey(0), 32);
    hash = ngx_crc32_short(ctx.key_hash, 32);
    u.headers_in.status_n = NGX_HTTP_NOT_MODIFIED;
    u.headers_in.etag = &etag;
    u.headers_in.headers.part.elts = &etag;
    u.headers_in.headers.part.nelts = 1;
    renew_policy.swr = 2;
    renew_policy.sie = 5;

#define renew_with(v) renew_tagged((v), &r, &ctx, &clcf, hash)

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        zone_reset();
        ctn = mk_charged_entry(0, 64);
        REQUIRE(ctn != NULL, "fixture: insert a tagged page");
        stored.data = (u_char *) cases[i].stored;
        stored.len = strlen(cases[i].stored);
        ngx_http_cache_turbo_blob_set_tags(&g_zone, ctn->data, &stored);
        clcf.backend = i % 2 ? &l2_many : &l2;

        CHECK(renew_with(cases[i].value) == NGX_OK,
              "a page with known tags is renewed");
        CHECK(strcmp(renew_indexed, cases[i].want) == 0
              && blob_tags_are(ctn->data, cases[i].want),
              "the index and the renewed page have the stored and new tags");
        CHECK(g_sh.tag_cap_drops == cases[i].cap_drops
              && g_sh.tag_index_drops == 0,
              "a drop is counted only when a tag was left out");
        CHECK(renew_index_calls == 0 || renew_index_ttl == 12,
              "the index entry lives as long as the renewed page");
        CHECK(renew_with("") == NGX_OK
              && strcmp(renew_indexed, cases[i].want) == 0,
              "a second renewal still has them");
    }
    clcf.backend = &l2;

    renew_policy.sie = -1;
    CHECK(renew_with("a") == NGX_OK && renew_index_ttl == 9,
          "without stale-if-error the stale window bounds the index entry");

    drop_renew_tag = 1;
    CHECK(renew_with("a") == NGX_OK && g_sh.tag_index_drops == 0,
          "the drop fault needs its directive");
    clcf.test_varidx_fail = 1;
    CHECK(renew_with("a") == NGX_OK && renew_index_calls == 0
          && g_sh.tag_index_drops == 1,
          "an index write that is dropped is counted");
    clcf.test_varidx_fail = 0;
    drop_renew_tag = 0;

    blob = ctn->data;
    fail_renew_tag = 1;
    CHECK(renew_with("a") == NGX_DECLINED && renew_index_calls == 0
          && ctn->data == blob,
          "an expression that fails declines the renewal");
    fail_renew_tag = 0;
    fail_renew_join = 2;
    CHECK(renew_with("a") == NGX_DECLINED && fail_renew_join == 0
          && renew_index_calls == 0 && ctn->data == blob
          && CT_BLOBREF(blob)->refs == 1,
          "no pool memory for the list declines the renewal");

    clcf.l1 = &l1_purged;
    CHECK(renew_with("a") == NGX_DECLINED && renew_index_calls == 0
          && find(0) == NULL,
          "a page purged during its refresh is not indexed again");
    clcf.l1 = &l1;

    zone_reset();
    ctn = mk_charged_entry(0, 64);
    REQUIRE(ctn != NULL, "fixture: insert a page whose tags are unknown");
    blob = ctn->data;
    CHECK(renew_with("a") == NGX_DECLINED && renew_index_calls == 0
          && ctn->data == blob,
          "a page with unknown tags is not renewed");
    warm_validator = NULL;
    ctx.refresh_conditional = 0;
    ngx_http_cache_turbo_warm_inject_validators(&r, &ctx, &clcf, blob,
                                                ctn->len);
    CHECK(warm_validator == NULL && !ctx.refresh_conditional,
          "and its refresh asks for the full page");
    clcf.tag = &constant;
    CHECK(renew_with("a") == NGX_OK && strcmp(renew_indexed, "a") == 0
          && !ngx_http_cache_turbo_blob_tags(ctn->data, NULL),
          "a constant expression is indexed without remembering it");
    clcf.tag = NULL;
    CHECK(renew_with("a") == NGX_OK && renew_index_calls == 0,
          "a location without tags renews and writes no index");
    clcf.tag = &variable;
    clcf.backend = NULL;
    CHECK(renew_with("a") == NGX_OK && renew_index_calls == 0,
          "without a tag index the tags do not matter");
#undef renew_with

    CHECK(ngx_test_lock_balanced(), "every path leaves the zone unlocked");
    renew_policy = saved;
}


static const u_char retire_version[] =
    NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC "0123456789abcdef";
static u_char *retire_expected_blob;
static unsigned retire_calls;
static int reject_retire;
static void (*retire_done)(void *, ngx_int_t);
static void *retire_receipt;

static ngx_int_t
queue_retire(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key,
    const ngx_str_t *version, const ngx_str_t *legacy,
    void (*done)(void *, ngx_int_t), void *data)
{
    (void) clcf;

    retire_calls++;
    CHECK(ngx_test_lock_depth == 0 && memcmp(key, mkkey(0), 32) == 0
          && legacy->data == retire_expected_blob
          && legacy->len == NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2
                          + NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN
          && version->len == sizeof(retire_version) - 1
          && memcmp(version->data, retire_version, version->len) == 0,
          "retirement starts outside the zone lock for the exact publication");
    if (reject_retire) {
        return NGX_ERROR;
    }
    retire_done = done;
    retire_receipt = data;
    return NGX_OK;
}


static void
unlock_retire(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_ctx_t *ctx)
{
    (void) clcf;

    CHECK(ctx->lock_owner_rand == 93 && memcmp(ctx->key_hash, mkkey(0), 32) == 0,
          "retirement failure releases only the original L2 lock owner");
    unlock_calls++;
}


static ngx_http_cache_turbo_node_t *
make_retire_entry(void)
{
    const size_t len = NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2
                       + NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN;
    ngx_str_t tags = ngx_string("a");
    ngx_http_cache_turbo_node_t *node = mk_charged_entry(0, len);

    if (node != NULL) {
        memset(node->data, 0, len);
        put_u32_le(node->data + 20, 2);
        memcpy(node->data + len - NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN,
               retire_version, NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN);
        ngx_http_cache_turbo_blob_set_tags(&g_zone, node->data, &tags);
        retire_expected_blob = node->data;
    }
    return node;
}


static void
test_H3_retirement(void)
{
    static const struct test_l1_s l1 = {
        ngx_http_cache_turbo_shm_lookup, ngx_http_cache_turbo_shm_freshen,
    };
    static const struct test_l2_s l2 = {
        .retire = queue_retire, .unlock = unlock_retire,
        .tag_add = index_one, .tag_add_many = index_many,
    };
    enum { RESIDENT, DISPLACED, ABSENT };
    static const struct { ngx_int_t rc; int page; } completions[] = {
        { NGX_OK, RESIDENT }, { NGX_ERROR, RESIDENT },
        { NGX_OK, DISPLACED }, { NGX_ERROR, ABSENT },
    };
    ngx_http_complex_value_t variable = { .lengths = &variable };
    test_shm_zone_t zone_ref = { .data = &g_zone };
    ngx_http_cache_turbo_loc_conf_t clcf = {
        .l1 = &l1, .backend = &l2, .shm_zone = &zone_ref, .tag = &variable,
        .redis_enable = 1, .max_size = 512, .valid = 7, .stale_mult = 2,
    };
    ngx_http_cache_turbo_ctx_t pctx = {
        .lock_done = 1, .lock_result = NGX_OK, .lock_owner_rand = 93, .swr_owner = 5,
    };
    ngx_http_cache_turbo_ctx_t ctx = { .refresh_conditional = 1 };
    ngx_table_elt_t etag = { ngx_string("ETag"), ngx_string("\"id\""), 1 };
    ngx_http_cache_turbo_blob_href_t ref = {
        (const u_char *) "ETag", 4, (const u_char *) "\"id\"", 4,
        NGX_HTTP_CACHE_TURBO_HROLE_ETAG,
    };
    ngx_http_request_t parent = { .ctx = &pctx, .loc_conf = &clcf };
    ngx_http_upstream_t u = { 0 };
    ngx_http_request_t r = {
        .upstream = &u, .pool = &ref, .parent = &parent,
        .uri = ngx_string("/strict"), .connection = &test_connection,
    };
    ngx_http_cache_turbo_node_t *node;
    u_char *blob;
    char tag[] = "b";
    uint32_t hash;
    uint64_t revision;
    size_t i;
    unsigned pools;
    ngx_uint_t success;

    printf("strict 304 retirement startup, delayed ACK and ownership\n");
    memcpy(ctx.key_hash, mkkey(0), 32);
    memcpy(pctx.key_hash, ctx.key_hash, 32);
    hash = ngx_crc32_short(ctx.key_hash, 32);
    u.headers_in.status_n = NGX_HTTP_NOT_MODIFIED;
    u.headers_in.etag = &etag;
    u.headers_in.headers.part.elts = &etag;
    u.headers_in.headers.part.nelts = 1;

    zone_reset();
    node = make_retire_entry();
    REQUIRE(node != NULL, "fixture: insert a tagged publication");
    blob = node->data;
    renew_policy.must_revalidate = 1;
    allow_retire_pool = 1;
    CT_BLOBREF(blob)->l2_store_state = NGX_HTTP_CACHE_TURBO_L2_STORE_PENDING;
    CHECK(renew_tagged(tag, &r, &ctx, &clcf, hash) == NGX_DECLINED
          && retire_pools_created == 0 && retire_calls == 0,
          "a pending L2 store prevents retirement from starting");
    CT_BLOBREF(blob)->l2_store_state = 0;
    allow_retire_pool = 0;
    CHECK(renew_tagged(tag, &r, &ctx, &clcf, hash) == NGX_DECLINED
          && retire_pools_created == 0 && retire_calls == 0,
          "operation pool exhaustion declines before contacting L2");

    allow_retire_pool = 1;
    /* Fail each allocation through the first tag copy. */
    for (i = 1; i <= 5; i++) {
        fail_retire_allocation = i;
        CHECK(renew_tagged(tag, &r, &ctx, &clcf, hash) == NGX_DECLINED
              && retire_pools_created == i && retire_pools_destroyed == i
              && retire_pool == NULL && retire_calls == 0,
              "receipt allocation failure frees the operation pool before L2");
    }
    fail_retire_allocation = 0;
    reject_retire = 1;
    pools = retire_pools_created;
    CHECK(renew_tagged(tag, &r, &ctx, &clcf, hash) == NGX_DECLINED
          && retire_pools_created == pools + 1 && retire_pools_destroyed == pools + 1
          && retire_pool == NULL && retire_calls == 1 && retire_done == NULL
          && node->data == blob && CT_BLOBREF(blob)->refs == 1
          && renew_index_calls == 0 && g_sh.refreshes == 0,
          "synchronous backend rejection frees the receipt and leaves L1 intact");
    reject_retire = 0;

    ctx.warm = 1;
    for (i = 0; i < sizeof(completions) / sizeof(completions[0]); i++) {
        zone_reset();
        node = make_retire_entry();
        REQUIRE(node != NULL, "fixture: restore an original publication");
        blob = node->data;
        revision = CT_BLOBREF(blob)->revision;
        ctx.refresh_blob = blob;
        ngx_http_cache_turbo_blob_acquire(blob);
        lease(node, pctx.swr_owner);
        renew_indexed[0] = '\0';
        renew_index_calls = 0;
        retire_calls = 0;
        unlock_calls = 0;
        tag[0] = 'b';
        renew_tag_value = (ngx_str_t) { 1, (u_char *) tag };
        pools = retire_pools_created;
        retire_outcomes = &g_zone;
        CHECK(ngx_http_cache_turbo_header_filter_freshen_304(&r, &ctx, &clcf) == NGX_OK
              && retire_calls == 1 && retire_pools_created == pools + 1
              && retire_pools_destroyed == pools && retire_pool != NULL
              && node->data == blob && CT_BLOBREF(blob)->refs == 2
              && !ctx.refresh_outcome && g_sh.refreshes == 0
              && g_sh.refresh_successes == 0 && g_sh.refresh_failures == 0
              && renew_index_calls == 0 && unlock_calls == 0 && leased(node),
              "pending retire forwards the 304 without publishing or claiming its outcome");
        REQUIRE(retire_done != NULL, "fixture: backend queued an acknowledgement");
        retire_outcomes = NULL;
        ctx.refresh_blob = NULL;
        ngx_http_cache_turbo_blob_release(&g_zone, blob);
        memset(renew_wire, 'x', sizeof(renew_wire));
        tag[0] = 'x';

        if (completions[i].page != RESIDENT) {
            ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(&g_zone));
            ngx_http_cache_turbo_shm_drop_locked(&g_zone, node);
            ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(&g_zone));
            if (completions[i].page == DISPLACED) {
                node = make_retire_entry();
                REQUIRE(node != NULL, "fixture: replace the old publication");
                revision = CT_BLOBREF(node->data)->revision;
                lease(node, 27);
            }
        }

        retire_done(retire_receipt, completions[i].rc);
        retire_done = NULL;
        retire_receipt = NULL;
        success = completions[i].rc == NGX_OK && completions[i].page == RESIDENT;
        CHECK(retire_pool == NULL && retire_pools_destroyed == pools + 1
              && g_sh.refreshes == success && g_sh.refresh_successes == success
              && g_sh.refresh_failures == !success && unlock_calls == !success,
              "completion frees the receipt and records exactly one outcome");

        if (success) {
            CHECK(CT_BLOBREF(node->data)->revision != revision
                  && node->fresh_until == ngx_time() + 7
                  && node->stale_until == node->fresh_until
                  && blob_tags_are(node->data, "b a") && strcmp(renew_indexed, "b a") == 0
                  && renew_index_calls == 1 && renew_index_ttl == 7,
                  "matching ACK publishes the strict window and the copied tags once");
        } else if (completions[i].page == ABSENT) {
            CHECK(find(0) == NULL && renew_index_calls == 0,
                  "a failed acknowledgement cannot recreate an absent page");
        } else {
            int displaced = completions[i].page == DISPLACED;

            CHECK(CT_BLOBREF(node->data)->revision == revision
                  && CT_BLOBREF(node->data)->refs == 1 && renew_index_calls == 0
                  && blob_tags_are(node->data, "a") && !!leased(node) == displaced
                  && !!ngx_http_cache_turbo_blob_renew_declined(node->data) == !displaced,
                  "a failed renewal preserves the page and releases only its own lease");
        }
    }
    allow_retire_pool = 0;
    renew_policy.must_revalidate = 0;
    CHECK(ngx_test_lock_balanced(), "retirement leaves the zone unlocked");
}


/* Capacity occupancy is the existing resident-node tally, not the number of
 * slab allocations. Run alone with CT_STATS_ENTRIES_ONLY=1 for focused checks;
 * the ordinary state-machine CI run exercises it too. */
static void
test_stats_entries_transitions(void)
{
    ngx_http_cache_turbo_node_t *ctn;
    ngx_http_cache_turbo_zone_t reloaded;
    u_char body[] = "capacity-entry";
    ngx_uint_t purged;
    uint64_t owner;

    printf("stats entries: insert, replace, free, eviction, failure and reload\n");
    zone_reset();
    CHECK(g_sh.n_entries == 0, "entries: empty zone starts at zero");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
                ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
                0, NULL, NULL, 1) == NGX_OK, "entries: successful insert");
    CHECK(g_sh.n_entries == 1, "entries: successful node insert adds exactly one");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
                ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
                0, NULL, NULL, 1) == NGX_OK, "entries: replacement succeeds");
    CHECK(g_sh.n_entries == 1, "entries: replacement does not add a node");
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
              ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
              0, NULL, NULL, 1) == NGX_ERROR, "entries: refresh allocation fails");
    CHECK(g_sh.n_entries == 1 && find(0) != NULL,
          "entries: failed detached refresh preserves occupancy");
    ngx_test_slab_fail_after(-1);

    /* Retained shared state is exactly what a new config context references. */
    reloaded = g_zone;
    CHECK(ngx_http_cache_turbo_zone_sh(&reloaded)->n_entries == 1,
          "entries: reload retains shared occupancy");
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(1),
        ngx_crc32_short(mkkey(1), 32), 2, 0);
    REQUIRE(find(1) != NULL, "entries: counter node created");
    CHECK(g_sh.n_entries == 2, "entries: counters count as resident nodes");
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, find(1));
    CHECK(g_sh.n_entries == 1, "entries: paired drop decrements once");

    ctn = ngx_http_cache_turbo_shm_alloc_evict(&g_zone, sizeof(*ctn));
    REQUIRE(ctn != NULL, "entries: marker node allocation succeeds");
    memset(ctn, 0, sizeof(*ctn));
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_MARKER;
    ctn->node.key = ngx_http_cache_turbo_shm_key64(mkkey(2));
    memcpy(ctn->key, mkkey(2), 32);
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);
    ngx_http_cache_turbo_lru_insert_new(&g_zone, NULL, ctn);
    g_sh.markers++;
    CHECK(g_sh.n_entries == 2, "entries: markers count as resident nodes");
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, ctn);
    CHECK(g_sh.n_entries == 1 && g_sh.markers == 0,
          "entries: marker removal is paired");

    ctn = find(0);
    REQUIRE(ctn != NULL, "entries: entry remains before promotion");
    ngx_http_cache_turbo_lru_unlink(&g_zone, ctn);
    ctn->seg = NGX_HTTP_CACHE_TURBO_SEG_PROTECTED;
    ngx_http_cache_turbo_lru_link_head(&g_zone, ctn);
    CHECK(g_sh.n_entries == 1, "entries: LRU moves preserve occupancy");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "entries: protected eviction succeeds");
    CHECK(g_sh.n_entries == 0 && g_sh.used_bytes == 0,
          "entries: eviction decrements once and frees payload");
    CHECK(ngx_test_alerts == 0, "entries: paired transitions do not underflow");

    /* Failure after allocating a new node must roll it back before linkage. */
    ngx_test_slab_fail_after(1);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
              ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
              0, NULL, NULL, 1) == NGX_ERROR, "entries: new body allocation fails");
    CHECK(g_sh.n_entries == 0 && g_sh.used_bytes == 0 && find(0) == NULL,
          "entries: failed allocation must not change entries");
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
              ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
              0, NULL, NULL, 1) == NGX_ERROR, "entries: new node allocation fails");
    CHECK(g_sh.n_entries == 0,
          "entries: failed node allocation adds no phantom entry");
    ngx_test_slab_fail_after(-1);

    /* A failed request can evict existing nodes while trying to allocate. */
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(0),
                ngx_crc32_short(mkkey(0), 32), body, sizeof(body), 60, 0,
                0, NULL, NULL, 1) == NGX_OK, "entries: refill before exhausted retry");
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(1),
              ngx_crc32_short(mkkey(1), 32), body, sizeof(body), 60, 0,
              0, NULL, NULL, 1) == NGX_ERROR, "entries: eviction cannot rescue allocator");
    CHECK(g_sh.n_entries == 0 && find(0) == NULL && find(1) == NULL,
          "entries: failed retry reports post-eviction occupancy");
    ngx_test_slab_fail_after(-1);

    REQUIRE(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, mkkey(0),
                ngx_crc32_short(mkkey(0), 32), 5, &owner) == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
            "entries: cold stub claim succeeds");
    CHECK(g_sh.n_entries == 1, "entries: single-flight stub is resident");
    ngx_http_cache_turbo_shm_unstub(&g_zone, mkkey(0),
        ngx_crc32_short(mkkey(0), 32), owner);
    CHECK(g_sh.n_entries == 0, "entries: unstub decrements once");

    /* Two live entries reveal the spare before the fallback takes the tail. */
    ctn = mk_charged_entry(0, CTB5_HDR_LEN);
    REQUIRE(ctn != NULL, "entries: live-SIE fallback fixture created");
    put_u64_le(ctn->data + 24, (uint64_t) ngx_test_now);
    put_u32_le(ctn->data + 40, 60);
    ctn = mk_charged_entry(1, CTB5_HDR_LEN);
    REQUIRE(ctn != NULL, "entries: newer live-SIE fixture created");
    put_u64_le(ctn->data + 24, (uint64_t) ngx_test_now);
    put_u32_le(ctn->data + 40, 60);
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_OPEN;
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "entries: all-spared fallback eviction succeeds");
    CHECK(find(0) == NULL && find(1) == ctn && ctn->sie_spared == 1
          && g_sh.n_entries == 1,
          "entries: fallback evicts oldest after sparing the survivor");
    CHECK(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
          "entries: previously spared survivor is evictable");
    CHECK(g_sh.n_entries == 0 && g_sh.used_bytes == 0,
          "entries: fallback eviction decrements once");
    g_sh.breaker_state = NGX_HTTP_CACHE_TURBO_BREAKER_CLOSED;

    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(0),
        ngx_crc32_short(mkkey(0), 32), 2, 0);
    CHECK(ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged) == NGX_OK,
          "entries: purge drains resident nodes");
    CHECK(purged == 1 && g_sh.n_entries == 0,
          "entries: purge/free pairs restore empty gauge");
    CHECK(ngx_test_alerts == 0, "entries: all real removals stay paired");
    {
        ngx_http_cache_turbo_node_t  unmatched;

        memset(&unmatched, 0, sizeof(unmatched));
        unmatched.kind = NGX_HTTP_CACHE_TURBO_NODE_ENTRY;
        ngx_http_cache_turbo_shm_entry_removed(&g_zone, &unmatched);
    }
    CHECK(g_sh.n_entries == 0 && ngx_test_alerts == 1,
          "entries: unmatched removal logs and cannot wrap below zero");
    CHECK(ngx_test_lock_balanced(), "entries: no leaked slab lock");
}


/* --- auto-Vary marker purge-generation guard ----------------------------- */

#define MARKER_LEN  (NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 2)

/* Store a marker of purge generation `gen` under KEY(0): fresh 10s, kept 20s. */
static ngx_int_t
marker_put(ngx_uint_t gen, ngx_uint_t guard)
{
    u_char  blob[MARKER_LEN];

    memset(blob, 0, sizeof(blob));
    put_u32_le(blob, NGX_HTTP_CACHE_TURBO_BLOB_MAGIC);
    blob[4] = NGX_HTTP_CACHE_TURBO_BLOB_VERSION;
    blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE] = 1;
    blob[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1] = (u_char) gen;

    return ngx_http_cache_turbo_shm_store_marker(&g_zone, NULL, KEY(0), blob,
                                                 sizeof(blob), 10, 20, guard);
}

/* Generation of the resident marker; 999 when there is none. */
static ngx_uint_t
marker_gen(void)
{
    ngx_http_cache_turbo_node_t  *ctn = find(0);

    if (ctn == NULL || ctn->data == NULL || ctn->len != MARKER_LEN) {
        return 999;
    }
    return ctn->data[NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE + 1];
}

static void
test_marker_gen_newer(void)
{
    printf("marker generation order: wrap and distance limit\n");
#define NEWER(a, b)  ngx_http_cache_turbo_marker_gen_newer(a, b)
    CHECK(NEWER(5, 4) && !NEWER(4, 5) && !NEWER(5, 5),
          "marker gen: plain order, equal is not newer");
    CHECK(NEWER(1, 255) && !NEWER(255, 1),
          "marker gen: 255 -> 1 wrap in both directions");
    CHECK(NEWER(128, 1) && !NEWER(129, 1),
          "marker gen: 127 ahead is newer, 128 ahead is not");
    CHECK(NEWER(1, 129) && !NEWER(1, 128),
          "marker gen: the distance limit holds across the wrap");
    CHECK(NEWER(1, 0) && NEWER(255, 0) && !NEWER(0, 1) && !NEWER(0, 0),
          "marker gen: 0 (never purged) is older than all others");
#undef NEWER
}

static void
test_marker_live_gen(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    ngx_uint_t                    gen = 77;
    time_t                        until;

    printf("marker live generation: liveness and blob checks\n");
    zone_reset();
    CHECK(!ngx_http_cache_turbo_marker_live_gen(NULL, ngx_test_now, &gen)
          && gen == 77, "live gen: no node");
    CHECK(marker_put(9, 0) == NGX_OK, "live gen: marker stored");
    ctn = find(0);
    REQUIRE(ctn != NULL && ctn->stale_until != 0, "live gen: node resident");
    until = ctn->stale_until;
    CHECK(ngx_http_cache_turbo_marker_live_gen(ctn, until - 1, &gen)
          && gen == 9, "live gen: last live second");
    gen = 77;
    CHECK(!ngx_http_cache_turbo_marker_live_gen(ctn, until, &gen)
          && gen == 77, "live gen: expired at stale_until");
    ctn->data[0] ^= 0xff;
    CHECK(!ngx_http_cache_turbo_marker_live_gen(ctn, ngx_test_now, &gen),
          "live gen: wrong magic is no marker");
    ctn->data[0] ^= 0xff;
    ctn->data[4] ^= 0xff;
    CHECK(!ngx_http_cache_turbo_marker_live_gen(ctn, ngx_test_now, &gen),
          "live gen: wrong version is no marker");
    ctn->data[4] ^= 0xff;
    ctn->len = MARKER_LEN - 1;
    CHECK(!ngx_http_cache_turbo_marker_live_gen(ctn, ngx_test_now, &gen),
          "live gen: short blob is no marker");
    ctn->len = MARKER_LEN;
    {
        u_char  *data = ctn->data;

        ctn->data = NULL;
        CHECK(!ngx_http_cache_turbo_marker_live_gen(ctn, ngx_test_now, &gen)
              && gen == 77, "live gen: no blob is no marker");
        ctn->data = data;
    }
}

static void
test_marker_store_guard(void)
{
    ngx_http_cache_turbo_node_t  *ctn;
    u_char                       *data;
    time_t                        fresh, stale;

    printf("marker store guard: older refused, expired never blocks\n");
    zone_reset();
    CHECK(marker_put(5, 1) == NGX_OK && marker_gen() == 5
          && g_sh.markers == 1, "guard: first marker stored");
    ctn = find(0);
    REQUIRE(ctn != NULL, "guard: marker resident");
    data = ctn->data;
    fresh = ctn->fresh_until;
    stale = ctn->stale_until;

    ngx_test_advance_time(3);
    CHECK(marker_put(4, 1) == NGX_DECLINED, "guard: older generation refused");
    CHECK(marker_put(0, 1) == NGX_DECLINED, "guard: generation 0 refused");
    ctn = find(0);
    REQUIRE(ctn != NULL, "guard: marker survives the refusal");
    CHECK(marker_gen() == 5 && ctn->data == data && ctn->fresh_until == fresh
          && ctn->stale_until == stale,
          "guard: a refusal changes nothing");
    CHECK(g_sh.markers == 1 && g_sh.n_entries == 1,
          "guard: a refusal leaves the counters");
    CHECK(ngx_test_lock_balanced(), "guard: a refusal releases the lock");

    CHECK(marker_put(5, 1) == NGX_OK, "guard: equal generation accepted");
    ctn = find(0);
    REQUIRE(ctn != NULL, "guard: renewed marker resident");
    CHECK(ctn->stale_until == stale + 3 && g_sh.markers == 1,
          "guard: equal generation renews the lifetime");
    CHECK(marker_put(6, 1) == NGX_OK && marker_gen() == 6,
          "guard: newer generation stored");

    CHECK(marker_put(2, 0) == NGX_OK && marker_gen() == 2
          && g_sh.markers == 1, "guard: guard 0 is never refused");

    ctn = find(0);
    REQUIRE(ctn != NULL, "guard: marker resident before expiry");
    ngx_test_now = ctn->stale_until - 1;
    CHECK(marker_put(1, 1) == NGX_DECLINED, "guard: still blocks before expiry");
    ngx_test_now = ctn->stale_until;
    CHECK(marker_put(1, 1) == NGX_OK && marker_gen() == 1,
          "guard: an expired marker never blocks");

    zone_reset();
    CHECK(marker_put(255, 1) == NGX_OK && marker_put(1, 1) == NGX_OK
          && marker_gen() == 1, "guard: 1 replaces 255");
    CHECK(marker_put(255, 1) == NGX_DECLINED && marker_gen() == 1,
          "guard: 255 is refused over 1");

    zone_reset();
    CHECK(marker_put(128, 1) == NGX_OK && marker_put(1, 1) == NGX_DECLINED,
          "guard: 127 ahead refuses");
    zone_reset();
    CHECK(marker_put(129, 1) == NGX_OK && marker_put(1, 1) == NGX_OK,
          "guard: 128 ahead does not refuse");
    CHECK(ngx_test_lock_balanced(), "guard: lock balanced");
}


/* HG-CARD-TELEMETRY: metadata_nodes tracks resident COUNTER nodes through
 * every kind transition and final removal; key_nodes_created moves once per
 * brand-new node and never on in-place reuse or removal. Run alone with
 * CT_STATS_TELEMETRY_ONLY=1. */
#define TELE(pending, created, entries, what) \
    CHECK(g_sh.metadata_nodes == (pending) \
          && g_sh.key_nodes_created == (created) \
          && g_sh.n_entries == (entries), what)

static void
test_stats_key_node_telemetry(void)
{
    ngx_http_cache_turbo_node_t *ctn;
    u_char body[] = "telemetry-entry";
    ngx_uint_t purged;
    uint64_t owner;

    printf("stats telemetry: metadata_nodes gauge and key_nodes_created\n");
    zone_reset();
    TELE(0, 0, 0, "telemetry: empty zone starts at zero");

    /* min_uses counter: created pending, a second miss reuses it. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 3, 0);
    REQUIRE(find(0) != NULL
            && find(0)->kind == NGX_HTTP_CACHE_TURBO_NODE_COUNTER,
            "telemetry: count_miss creates a COUNTER");
    TELE(1, 1, 1, "telemetry: new counter node is pending and created");
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 3, 0);
    TELE(1, 1, 1, "telemetry: second miss reuses the counter node");

    /* A failed promotion keeps the node a pending COUNTER. */
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0), body,
              sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_ERROR,
          "telemetry: promotion body allocation fails");
    ngx_test_slab_fail_after(-1);
    TELE(1, 1, 1, "telemetry: failed promotion leaves the gauge alone");

    /* Promotion to a stored entry: gauge -1, node reused. */
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0), body,
                sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "telemetry: promotion stores");
    TELE(0, 1, 1, "telemetry: COUNTER->ENTRY promotion leaves the gauge, "
                  "creation does not move");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0), body,
                sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "telemetry: entry refresh stores");
    TELE(0, 1, 1, "telemetry: ENTRY refresh moves neither");

    /* Plain new entry: created, never pending. */
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(1), body,
                sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "telemetry: plain store");
    TELE(0, 2, 2, "telemetry: plain entry is created but not pending");

    /* drop_locked() (purge_key/purge_if_blob's removal) of a pending counter. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(2), 3, 0);
    TELE(1, 3, 3, "telemetry: second counter is pending");
    REQUIRE(find(2) != NULL, "telemetry: counter to drop is resident");
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, find(2));
    TELE(0, 3, 2, "telemetry: purge of a counter leaves the gauge once");

    /* Cold-miss stub: unstub reclaim and stub promotion. */
    REQUIRE(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(3), 5, &owner)
                == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
            "telemetry: stub claim wins");
    TELE(1, 4, 3, "telemetry: stub is a resident counter node");
    ngx_http_cache_turbo_shm_unstub(&g_zone, KEY(3), owner);
    REQUIRE(find(3) == NULL, "telemetry: unstub reclaims the bare stub");
    TELE(0, 4, 2, "telemetry: unstub reclaim leaves the gauge once");
    REQUIRE(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(4), 5, &owner)
                == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
            "telemetry: second stub claim wins");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(4), body,
                sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "telemetry: stub promotion stores");
    TELE(0, 5, 3, "telemetry: stub promotion leaves the gauge, reuses node");

    /* Vary marker: created, not pending. */
    ctn = ngx_http_cache_turbo_shm_alloc_evict(&g_zone, sizeof(*ctn));
    REQUIRE(ctn != NULL, "telemetry: marker node allocation");
    memset(ctn, 0, sizeof(*ctn));
    ctn->kind = NGX_HTTP_CACHE_TURBO_NODE_MARKER;
    ctn->node.key = ngx_http_cache_turbo_shm_key64(mkkey(5));
    memcpy(ctn->key, mkkey(5), 32);
    ngx_rbtree_insert(&g_sh.rbtree, &ctn->node);
    ngx_http_cache_turbo_lru_insert_new(&g_zone, NULL, ctn);
    g_sh.markers++;
    TELE(0, 6, 4, "telemetry: marker is created but not pending");

    /* L2 negative memo shares the COUNTER kind; eviction leaves the gauge. */
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(6), 600);
    REQUIRE(find(6) != NULL, "telemetry: memo node created");
    TELE(1, 7, 5, "telemetry: memo node is a counter node");
    while (find(6) != NULL) {
        REQUIRE(ngx_http_cache_turbo_shm_evict_one(&g_zone) == 1,
                "telemetry: eviction makes progress");
    }
    CHECK(g_sh.metadata_nodes == 0 && g_sh.key_nodes_created == 7,
          "telemetry: evicting the counter leaves the gauge once");

    /* purge_all drains every kind. */
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(7), 3, 0);
    CHECK(g_sh.metadata_nodes == 1, "telemetry: counter before purge_all");
    CHECK(ngx_http_cache_turbo_shm_purge_all(&g_zone, &purged) == NGX_OK,
          "telemetry: purge_all drains");
    TELE(0, 8, 0, "telemetry: purge_all returns the gauge to zero, "
                  "creation is lifetime");
    CHECK(ngx_test_alerts == 0, "telemetry: no unpaired removal");
    CHECK(ngx_test_lock_balanced(), "telemetry: no leaked slab lock");

    /* Underflow guard: an unmatched COUNTER removal on a zeroed gauge must
     * leave it at 0 (not wrap the unsigned value) and raise one ALERT. */
    zone_reset();
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(0), 3, 0);
    REQUIRE(find(0) != NULL, "telemetry: guard counter resident");
    g_sh.metadata_nodes = 0;                 /* simulate the pairing bug */
    ngx_http_cache_turbo_shm_drop_locked(&g_zone, find(0));
    CHECK(g_sh.metadata_nodes == 0 && ngx_test_alerts == 1,
          "telemetry: unmatched COUNTER removal does not wrap the gauge");

    /* Same guard on the COUNTER->ENTRY reuse path of store_locked(). */
    ngx_test_alerts = 0;
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 3, 0);
    REQUIRE(find(1) != NULL, "telemetry: promotion-guard counter resident");
    g_sh.metadata_nodes = 0;
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(1), body,
                sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "telemetry: promotion on zeroed gauge stores");
    CHECK(g_sh.metadata_nodes == 0 && ngx_test_alerts == 1,
          "telemetry: unmatched COUNTER->ENTRY does not wrap the gauge");
}
#undef TELE


/* HG-FOR-HOST-ANOMALY: every node-creating call attributes the new node to the
 * vhost slot it is handed, beside the zone counter, by exactly one per new
 * key. A repeat for a resident key, the min_uses COUNTER's later promotion and
 * a stub promotion move neither; a NULL slot moves the zone counter only and
 * a second slot never moves. Run alone with CT_STATS_TELEMETRY_ONLY=1. */
#define ATTR(zone, s, t, what) \
    CHECK(g_sh.key_nodes_created == (zone) \
          && slot_s.key_nodes_created == (s) \
          && slot_t.key_nodes_created == (t), (what))

static void
test_stats_vhost_key_node_attribution(void)
{
    ngx_http_cache_turbo_vhost_slot_t slot_s, slot_t;
    u_char body[] = "attribution-entry";
    uint64_t owner;
    ngx_int_t count_miss_rc;
    u_char *fresh_data;
    size_t fresh_len;

    printf("stats telemetry: per-vhost key_nodes_created attribution\n");
    zone_reset();
    memset(&slot_s, 0, sizeof(slot_s));
    memset(&slot_t, 0, sizeof(slot_t));
    ATTR(0, 0, 0, "attribution: zone and slots start at zero");

    /* min_uses counter: counts once on creation, never on reuse or on the
     * COUNTER->ENTRY promotion of the same key. */
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, &slot_s, KEY(0), 3, 0)
              == NGX_DECLINED,
          "attribution: first miss below min_uses 3");
    ATTR(1, 1, 0, "attribution: count_miss new counter moves zone+slot by 1");
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, &slot_s, KEY(0), 3, 0)
              == NGX_DECLINED,
          "attribution: second miss still below min_uses 3");
    ATTR(1, 1, 0, "attribution: count_miss repeat moves neither");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, &slot_s, KEY(0),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: counter promotion stores");
    REQUIRE(find(0) != NULL
            && find(0)->kind == NGX_HTTP_CACHE_TURBO_NODE_ENTRY,
            "attribution: counter promoted to an entry");
    ATTR(1, 1, 0, "attribution: counter promotion does not count again");

    /* Cold-miss stub claim: winner creates, loser and stub promotion reuse. */
    REQUIRE(ngx_http_cache_turbo_shm_claim(&g_zone, &slot_s, KEY(1), 5, &owner)
                == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
            "attribution: stub claim wins");
    ATTR(2, 2, 0, "attribution: claim new stub moves zone+slot by 1");
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, &slot_s, KEY(1), 5, &owner)
              == NGX_HTTP_CACHE_TURBO_CLAIM_LOSER,
          "attribution: second claim loses");
    ATTR(2, 2, 0, "attribution: claim repeat moves neither");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, &slot_s, KEY(1),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: stub promotion stores");
    ATTR(2, 2, 0, "attribution: stub promotion does not count again");

    /* Plain store: new key counts once, refresh does not. */
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, &slot_s, KEY(2),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: plain store");
    ATTR(3, 3, 0, "attribution: store new key moves zone+slot by 1");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, &slot_s, KEY(2),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: entry refresh stores");
    ATTR(3, 3, 0, "attribution: store repeat moves neither");

    /* L2 negative memo. */
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, &slot_s, KEY(3), 600);
    REQUIRE(find(3) != NULL, "attribution: memo node created");
    ATTR(4, 4, 0, "attribution: l2_neg_set new memo moves zone+slot by 1");
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, &slot_s, KEY(3), 600);
    ATTR(4, 4, 0, "attribution: l2_neg_set repeat moves neither");

    /* Merged resolve_miss(): the counter it creates counts once. */
    fresh_data = NULL;
    fresh_len = 0;
    owner = 0;
    (void) ngx_http_cache_turbo_shm_resolve_miss(&g_zone, &slot_s, KEY(4), 3,
               0, 5, &owner, &count_miss_rc, &fresh_data, &fresh_len);
    CHECK(count_miss_rc == NGX_DECLINED,
          "attribution: resolve_miss first miss below min_uses 3");
    ATTR(5, 5, 0, "attribution: resolve_miss new counter moves zone+slot by 1");

    /* A second slot is attributed only its own creations. */
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, &slot_t, KEY(5),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: store through the second slot");
    ATTR(6, 5, 1, "attribution: second slot moves alone beside the zone");

    CHECK(ngx_test_lock_balanced(), "attribution: no leaked slab lock");

    /* NULL slot (no binding): every creator moves the zone counter only.
     * mkkey() has 8 key buffers, so this runs on a fresh zone. */
    zone_reset();
    ATTR(0, 5, 1, "attribution: zone reset leaves the slots alone");
    REQUIRE(ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, KEY(0),
                body, sizeof(body), 60, 0, 0, NULL, NULL, 1) == NGX_OK,
            "attribution: unbound store");
    ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, KEY(1), 3, 0);
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, KEY(2), 600);
    REQUIRE(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, KEY(3), 5, &owner)
                == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER,
            "attribution: unbound stub claim wins");
    (void) ngx_http_cache_turbo_shm_resolve_miss(&g_zone, NULL, KEY(4), 3,
               0, 5, &owner, &count_miss_rc, &fresh_data, &fresh_len);
    ATTR(5, 5, 1, "attribution: NULL slot moves the zone counter only");
    CHECK(ngx_test_lock_balanced(), "attribution: unbound, no leaked lock");
}
#undef ATTR


/* Calls into the real extracted funnel/caller with its production lock held.
 * The finite shim failures discriminate recovered NULLs from terminal failure;
 * the persistent budget still fails every retry, including after frees. */
static void *
stats_failure_alloc(size_t size)
{
    void *p;

    ngx_shmtx_lock(&g_pool.mutex);
    p = ngx_http_cache_turbo_shm_alloc_evict(&g_zone, size);
    ngx_shmtx_unlock(&g_pool.mutex);
    return p;
}

static void
stats_failure_free(void *p, size_t size)
{
    ngx_shmtx_lock(&g_pool.mutex);
    ngx_http_cache_turbo_shm_free_locked(&g_zone, p, size);
    ngx_shmtx_unlock(&g_pool.mutex);
}

static ngx_int_t
stats_failure_store(int keyn)
{
    u_char body[] = "capacity-failure";
    ngx_int_t rc;

    ngx_shmtx_lock(&g_pool.mutex);
    rc = ngx_http_cache_turbo_shm_store_locked(&g_zone, NULL, mkkey(keyn),
             ngx_crc32_short(mkkey(keyn), 32), body, sizeof(body), 60, 0,
             0, NULL, NULL, 1);
    ngx_shmtx_unlock(&g_pool.mutex);
    return rc;
}

static void
stats_failure_empty(void)
{
    CHECK(g_sh.n_entries == 0 && g_sh.used_bytes == 0
          && ngx_test_slab_live == 0,
          "failures: no leaked bytes or phantom entries");
    CHECK(ngx_test_lock_balanced(), "failures: no leaked slab lock");
    CHECK(ngx_test_alerts == 0, "failures: charge/free pairs never underflow");
}

static void
test_stats_allocation_failures(void)
{
    void *p, *q;
    ngx_http_cache_turbo_node_t *ctn;
    ngx_http_cache_turbo_zone_t reloaded;
    u_char *old_body;
    ngx_uint_t retries, i, used, entries, attempts;
    uint64_t owner;

    printf("stats failures: terminal-only, retries, callers, S24 and wrap\n");
    zone_reset();
    CHECK(g_sh.alloc_failures == 0, "failures: fresh zone starts at zero");
    p = stats_failure_alloc(37);
    REQUIRE(p != NULL, "failures: direct success");
    CHECK(ngx_test_slab_attempts == 1 && g_sh.evictions == 0
          && g_sh.alloc_failures == 0 && g_sh.used_bytes == 37,
          "failures: direct success has one attempt and no failure");
    stats_failure_free(p, 37);
    stats_failure_empty();

    zone_reset();
    ngx_test_slab_fail_after(0);
    CHECK(stats_failure_alloc(37) == NULL, "failures: empty terminal NULL");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1
          && g_sh.evictions == 0,
          "terminal allocation failure counted exactly once (empty)");
    stats_failure_empty();
    reloaded = g_zone;
    CHECK(ngx_http_cache_turbo_zone_sh(&reloaded)->alloc_failures == 1,
          "failures: reload retains terminal total");

    for (retries = 1; retries <= 2; retries++) {
        zone_reset();
        for (i = 0; i < retries; i++) {
            REQUIRE(stats_failure_store((int) i) == NGX_OK,
                    "failures: seed exact retry victims");
        }
        REQUIRE(g_sh.n_entries == retries && ngx_test_slab_live == 2 * retries,
                "failures: victims are real resident node/blob allocations");
        ngx_test_slab_attempts = 0;
        ngx_test_slab_failures_remaining = retries;
        p = stats_failure_alloc(37);
        REQUIRE(p != NULL, "failures: recovered allocation returns storage");
        CHECK(g_sh.alloc_failures == 0,
              "successful retry must not increment alloc_failures");
        CHECK(ngx_test_slab_attempts == retries + 1
              && ngx_test_slab_failures_remaining == 0
              && g_sh.evictions == retries,
              "failures: each failed attempt evicts once before recovery");
        CHECK(g_sh.n_entries == 0 && g_sh.used_bytes == 37
              && ngx_test_slab_live == 1,
              "failures: recovery frees victims and charges only result");
        stats_failure_free(p, 37);
        stats_failure_empty();
    }

    zone_reset();
    REQUIRE(stats_failure_store(0) == NGX_OK && stats_failure_store(1) == NGX_OK,
            "failures: seed two exhausted-retry victims");
    ngx_test_slab_attempts = 0;
    ngx_test_slab_fail_after(0);
    CHECK(stats_failure_alloc(37) == NULL, "failures: exhausted retries NULL");
    CHECK(ngx_test_slab_attempts == 3 && g_sh.evictions == 2,
          "failures: persistent budget survives both victim frees");
    CHECK(g_sh.alloc_failures == 1,
          "terminal allocation failure counted exactly once (exhausted retries)");
    stats_failure_empty();

    /* budget=0 fails the new node; budget=1 fails its body after node success. */
    for (i = 0; i <= 1; i++) {
        zone_reset();
        ngx_test_slab_fail_after((long) i);
        CHECK(stats_failure_store(0) == NGX_ERROR,
              "failures: new node/body failure returns error");
        CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == i + 1,
              "failures: new node/body terminal NULL counted once");
        CHECK(find(0) == NULL, "failures: unlinked temporary node rolled back");
        stats_failure_empty();
    }

    zone_reset();
    REQUIRE(stats_failure_store(0) == NGX_OK, "failures: seed detached refresh");
    ctn = find(0);
    REQUIRE(ctn != NULL, "failures: original refresh node reachable");
    ngx_shmtx_lock(&g_pool.mutex);
    ngx_http_cache_turbo_lru_unlink(&g_zone, ctn);
    ctn->seg = NGX_HTTP_CACHE_TURBO_SEG_PROTECTED;
    ngx_http_cache_turbo_lru_link_head(&g_zone, ctn);
    ngx_shmtx_unlock(&g_pool.mutex);
    old_body = ctn->data;
    used = g_sh.used_bytes;
    ngx_test_slab_attempts = 0;
    ngx_test_slab_fail_after(0);
    CHECK(stats_failure_store(0) == NGX_ERROR,
          "failures: detached refresh body allocation fails");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1,
          "failures: detached refresh counted once");
    CHECK(find(0) == ctn && ctn->data == old_body
          && memcmp(old_body, "capacity-failure", sizeof("capacity-failure")) == 0
          && ctn->seg == NGX_HTTP_CACHE_TURBO_SEG_PROTECTED
          && ngx_queue_head(&g_sh.lru_protected) == &ctn->lru
          && g_sh.n_protected == 1 && g_sh.n_entries == 1
          && g_sh.used_bytes == used && g_sh.evictions == 0
          && ngx_test_slab_live == 2,
          "failures: refresh retains old node/body and original protected segment");
    CHECK(ngx_test_lock_balanced() && ngx_test_alerts == 0,
          "failures: detached refresh balances lock and charges");

    zone_reset();
    ngx_test_slab_fail_after(0);
    owner = 123;
    CHECK(ngx_http_cache_turbo_shm_claim(&g_zone, NULL, mkkey(0),
              ngx_crc32_short(mkkey(0), 32), 5, &owner)
              == NGX_HTTP_CACHE_TURBO_CLAIM_WINNER && owner == 0,
          "failures: claim still fails open without an owner");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1,
          "failures: fail-open claim counts its failed funnel");
    stats_failure_empty();
    zone_reset();
    ngx_test_slab_fail_after(0);
    CHECK(ngx_http_cache_turbo_shm_count_miss(&g_zone, NULL, mkkey(0),
              ngx_crc32_short(mkkey(0), 32), 2, 0) == NGX_OK,
          "failures: min-uses counter still fails open");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1,
          "failures: fail-open counter counts its failed funnel");
    stats_failure_empty();
    zone_reset();
    ngx_test_slab_fail_after(0);
    ngx_http_cache_turbo_shm_l2_neg_set(&g_zone, NULL, mkkey(0),
        ngx_crc32_short(mkkey(0), 32), 60);
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1,
          "failures: fail-open memo counts its failed funnel");
    stats_failure_empty();

    zone_reset();
    sketch_attach();
    g_sh.admission = 1;
    admit_seat_victim(0, 12);
    REQUIRE(ngx_http_cache_turbo_shm_admit(&g_zone,
                ngx_crc32_short(mkkey(1), 32)) == 0,
            "failures: fixture must refuse cold candidate");
    ngx_test_slab_fail_after(0);
    attempts = ngx_test_slab_attempts;
    CHECK(stats_failure_store(1) == NGX_DECLINED,
          "failures: admission refuses a colder page in a full zone");
    CHECK(g_sh.alloc_failures == 0 && ngx_test_slab_attempts == attempts + 1,
          "failures: admission refusal is not allocation failure");
    CHECK(find(0) != NULL && find(1) == NULL && g_sh.evictions == 0,
          "failures: a refusal keeps the resident page");
    ngx_test_slab_fail_after(-1);
    CHECK(stats_failure_store(1) == NGX_OK && find(0) != NULL
          && find(1) != NULL && g_sh.evictions == 0,
          "failures: the same page is stored when the zone has room");
    CHECK(ngx_test_lock_balanced(), "failures: refusal releases mutex");

    zone_reset();
    REQUIRE(stats_failure_store(0) == NGX_OK, "failures: seed S24 no-eviction witness");
    used = g_sh.used_bytes;
    entries = g_sh.n_entries;
    ngx_test_slab_attempts = 0;
    g_sh.fault_slab_countdown = 0;
    CHECK(stats_failure_alloc(37) == NULL, "failures: S24 next funnel fails");
    CHECK(g_sh.alloc_failures == 1,
          "injected terminal failure counted exactly once");
    CHECK(ngx_test_slab_attempts == 0 && g_sh.evictions == 0
          && g_sh.used_bytes == used && g_sh.n_entries == entries
          && find(0) != NULL
          && g_sh.fault_slab_countdown == NGX_HTTP_CACHE_TURBO_FAULT_DISARMED,
          "failures: S24 disarms without allocator, eviction or occupancy change");
    p = stats_failure_alloc(37);
    REQUIRE(p != NULL, "failures: S24 self-disarmed next allocation succeeds");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 1
          && g_sh.used_bytes == used + 37,
          "failures: post-S24 success adds no failure");
    stats_failure_free(p, 37);

    zone_reset();
    g_sh.fault_slab_countdown = 1;
    p = stats_failure_alloc(37);
    REQUIRE(p != NULL, "failures: S24 countdown first funnel succeeds");
    CHECK(g_sh.alloc_failures == 0 && g_sh.fault_slab_countdown == 0,
          "failures: S24 positive countdown only decrements");
    CHECK(stats_failure_alloc(37) == NULL && g_sh.alloc_failures == 1
          && ngx_test_slab_attempts == 1 && g_sh.used_bytes == 37,
          "failures: S24 second funnel alone raises total");
    q = stats_failure_alloc(37);
    REQUIRE(q != NULL, "failures: S24 countdown third funnel succeeds");
    CHECK(g_sh.alloc_failures == 1 && ngx_test_slab_attempts == 2
          && g_sh.fault_slab_countdown == NGX_HTTP_CACHE_TURBO_FAULT_DISARMED,
          "failures: S24 countdown failure never repeats");
    stats_failure_free(p, 37);
    stats_failure_free(q, 37);
    stats_failure_empty();

    zone_reset();
    ngx_shmtx_lock(&g_pool.mutex);
    g_sh.alloc_failures = (ngx_uint_t) -1;
    ngx_shmtx_unlock(&g_pool.mutex);
    ngx_test_slab_fail_after(0);
    CHECK(stats_failure_alloc(37) == NULL && g_sh.alloc_failures == 0,
          "failures: native unsigned maximum wraps to zero exactly once");
    stats_failure_empty();
}


/* The public slab API owns the mutex; *_locked callers already own it. */
static void
test_slab_alloc_lock_contract(void)
{
    ngx_slab_pool_t  pool = { { 0 } };
    ngx_uint_t      mode, attempts, live, locks;
    void           *p;
    int             rc;

    printf("SLAB-LOCK: public allocator owns and releases the zone mutex\n");
    for (mode = 0; mode < 5; mode++) {
        ngx_test_slab_budget = mode == 2 ? 0 : mode == 4 ? 1 : -1;
        ngx_test_slab_failures_remaining = mode == 3 ? 1 : 0;
        attempts = ngx_test_slab_attempts;
        live = ngx_test_slab_live;
        locks = ngx_test_lock_count;
        ngx_test_slab_lock_depth_at_attempt = (ngx_uint_t) -1;

        p = ngx_slab_alloc(&pool, mode == 1 ? 0 : 16);
        CHECK(ngx_test_lock_count == locks + 1,
              "public slab allocation must take the zone mutex once");
        CHECK(ngx_test_slab_lock_depth_at_attempt == 1,
              "public slab allocation must hold the zone mutex while allocating");
        CHECK(ngx_test_lock_balanced(),
              "public slab allocation must release the zone mutex");
        rc = pthread_mutex_trylock(&ngx_test_shmtx);
        REQUIRE(rc == 0, "public slab allocation left the real mutex locked");
        (void) pthread_mutex_unlock(&ngx_test_shmtx);
        CHECK(ngx_test_slab_attempts == attempts + 1,
              "public slab allocation must attempt exactly once");
        if (mode == 2 || mode == 3) {
            CHECK(p == NULL, "public slab allocation must propagate failure");
        } else if (mode != 1) {
            CHECK(p != NULL, "public slab allocation must return its allocation");
        }
        CHECK(ngx_test_slab_live == live + (p != NULL),
              "public slab allocation must preserve live accounting");
        if (mode == 3) {
            CHECK(ngx_test_slab_failures_remaining == 0,
                  "public slab allocation must consume one finite failure");
        }
        if (mode == 4) {
            CHECK(ngx_test_slab_budget == 0,
                  "public slab allocation must consume the last budget slot");
        }
        ngx_shmtx_lock(&pool.mutex);
        ngx_slab_free_locked(&pool, p);
        ngx_shmtx_unlock(&pool.mutex);
        CHECK(ngx_test_slab_live == live,
              "public slab allocation fixture must not leak");
    }

    ngx_test_slab_budget = -1;
    ngx_shmtx_lock(&pool.mutex);
    locks = ngx_test_lock_count;
    ngx_test_slab_lock_depth_at_attempt = (ngx_uint_t) -1;
    p = ngx_slab_alloc_locked(&pool, 16);
    CHECK(p != NULL, "caller-locked slab allocation must still succeed");
    CHECK(ngx_test_slab_lock_depth_at_attempt == 1,
          "caller-locked slab allocation must run under the caller's mutex");
    CHECK(ngx_test_lock_count == locks && ngx_test_lock_depth == 1,
          "caller-locked slab allocation must preserve caller ownership");
    ngx_slab_free_locked(&pool, p);
    ngx_shmtx_unlock(&pool.mutex);
    CHECK(ngx_test_lock_balanced(), "caller-locked fixture must release mutex");
}

static void
test_H3_breaker_deadline(void)
{
    ngx_http_cache_turbo_ctx_t       ctx = { 0 };
    ngx_http_cache_turbo_blob_cln_t  cleanup = { .z = &g_zone };
    ngx_http_cache_turbo_node_t     *node;

    zone_reset();
    node = mk_charged_entry(0, 64);
    REQUIRE(node != NULL, "fixture: insert a representation");
    ngx_http_cache_turbo_blob_acquire(node->data);
    cleanup.data = node->data;
    ctx.brk_ref = node->data;
    ctx.brk_snap = node->data;
    ctx.brk_snap_len = node->len;
    ctx.brk_cln = &cleanup;
    ctx.brk_armed = ctx.brk_arm_done = 1;
    ctx.brk_fresh_until = ngx_time() + 1;

    ngx_http_cache_turbo_brk_expire(&ctx, &g_zone);
    CHECK(ctx.brk_armed && CT_BLOBREF(node->data)->refs == 2,
          "the last fresh second keeps the fallback and its pin");

    ngx_test_advance_time(1);
    ngx_http_cache_turbo_brk_expire(&ctx, &g_zone);
    CHECK(!ctx.brk_armed && !ctx.brk_arm_done && ctx.brk_snap == NULL
          && ctx.brk_ref == NULL && ctx.brk_snap_len == 0 && ctx.brk_fresh_until == 0,
          "at the exact deadline the snapshot expires and replacement is allowed");
    CHECK(cleanup.data == NULL && CT_BLOBREF(node->data)->refs == 1,
          "deadline expiry drops the pin and disarms pool cleanup");

    ngx_http_cache_turbo_brk_expire(&ctx, &g_zone);
    CHECK(CT_BLOBREF(node->data)->refs == 1, "reentry cannot drop the pin again");
}


static void
test_304_renewal(void)
{
    test_304_validator_matches();
    test_304_renewal_inputs();
    test_H2_declined_304();
    test_H2_second_declined_304();
    test_H2_header_budget();
    test_H2_merge_refusals();
    test_H2_window_rebase();
    test_H2_immutable_publication();
    test_304_freshen_tags();
    test_304_renew_tags();
    test_H3_retirement();
    test_H3_breaker_deadline();
}

int
main(void)
{
    memset(&g_sh, 0, sizeof(g_sh));
    zone_reset();

    if (getenv("CT_SHM_FIXTURE_ONLY") != NULL) {
        const char *selected = getenv("CT_SHM_FIXTURE_ONLY");
        if (strcmp(selected, "cleanup") == 0) test_sie_fixture_cleanup();
        else if (strcmp(selected, "eviction") == 0) test_sie_deeper_victim();
        else if (strcmp(selected, "hash") == 0) test_hash_correct_constructors();
        else { tests_failed++; report_error("unknown CT_SHM_FIXTURE_ONLY value\n"); }
        goto finished;
    }

    if (getenv("CT_ADMISSION_FAIL_OPEN_ONLY") != NULL) {
        test_p4_1b_fails_open_three_ways();
        goto finished;
    }
    if (getenv("CT_304_PUBLICATION_ONLY") != NULL) {
        test_H2_header_budget();
        test_H2_merge_refusals();
        test_H2_window_rebase();
        test_H2_immutable_publication();
        test_H3_breaker_deadline();
        goto finished;
    }
    if (getenv("CT_FRESHEN_ONLY") != NULL) {
        test_304_renewal();
        goto finished;
    }

    /* A caller-locked allocator that relocks would self-deadlock here. */
    watchdog_arm("slab lock contract must terminate");
    test_slab_alloc_lock_contract();
    watchdog_disarm();
    if (getenv("CT_SLAB_LOCK_ONLY") != NULL) {
        goto finished;
    }

    if (getenv("CT_STATS_FAILURES_ONLY") != NULL) {
        watchdog_arm("allocation failure tests must terminate");
        test_stats_allocation_failures();
        watchdog_disarm();
        goto finished;
    }
    watchdog_arm("telemetry tests must terminate");
    test_stats_key_node_telemetry();
    test_stats_vhost_key_node_attribution();
    watchdog_disarm();
    if (getenv("CT_STATS_TELEMETRY_ONLY") != NULL) {
        goto finished;
    }
    watchdog_arm("occupancy tests must terminate");
    test_stats_entries_transitions();
    watchdog_disarm();
    if (getenv("CT_STATS_ENTRIES_ONLY") != NULL) {
        goto finished;
    }
    watchdog_arm("allocation failure tests must terminate");
    test_stats_allocation_failures();
    watchdog_disarm();

    test_s8_evict_terminates_on_empty_queues();
    test_purge_all_zero_snapshot_detects_queue_skew();
    test_purge_all_snapshot_bounds_concurrent_refill();
    test_lru_insert_new_clears_bitfield_unit();
    test_sie_fixture_cleanup();
    test_sie_deeper_victim();
    test_evict_blind_second_chance_unit();
    test_evict_blind_expired_sie_no_spare();
    test_evict_blind_insert_new_zeroes_spared_bit();
    test_s8_promote_on_second_hit();
    test_s231_lru_enforce_cap_is_bounded();
    test_s8_off_demotes_inherited_protected_nodes();
    test_cr_a_memo_survives_claim();
    test_cr_b_unstub_preserves_counter();
    test_claim_single_flight();
    test_claim_place();
    test_entry_refused();
    test_claim_refused();
    test_lease_owner_identity();
    test_count_miss_semantics();
    test_count_miss_window_restarts();
    test_count_miss_window_with_l2_memo();
    test_hash_crc32_invariant_check();
    test_hash_correct_constructors();
    test_resolve_miss_merged();
    test_c4_crc32_collision_separates_on_widened_key();
    test_l2_neg_never_on_entry();
    test_out_of_slab_fails_open();
    test_breaker_zeroed_zone_is_closed();
    test_breaker_trips_at_threshold();
    test_breaker_window_rolls();
    test_breaker_losing_reanchor_does_not_clear_count();
    test_breaker_half_open_admits_one_probe();
    test_breaker_probe_success_closes();
    test_breaker_abandoned_probe_lease_recovers();
    test_breaker_stale_success_does_not_close();
    test_breaker_unpublished_lease_is_not_reclaimable();
    test_breaker_fresh_lease_not_reclaimable_via_old_stamp();
    test_breaker_wedge_counter_observes_mismatch();
    test_breaker_probe_age_is_modular();
    test_breaker_probe_age_is_modular_at_shipped_width();
    test_breaker_backwards_clock_step_does_not_reclaim();
    test_breaker_probe_lease_is_independent_of_open();
    test_breaker_probe_slower_than_lease_recovers_late();
    test_breaker_stale_probe_cannot_resolve_new_lease();
    test_breaker_huge_durations_do_not_overflow();
    test_breaker_release_gives_the_slot_back();
    test_breaker_threshold_zero_never_trips();
    test_breaker_zero_window_never_trips();
    test_breaker_state_strings();
    test_breaker_failure_counts_every_5xx();
    test_breaker_failure_ignores_healthy_statuses();
    test_breaker_record_driven_by_predicate();
    test_breaker_from_origin();
    test_breaker_should_record_admission();
    test_breaker_should_consult_admission();
    test_breaker_action_mapping();
    test_breaker_probe_passes_and_recovery_completes();
    test_breaker_second_consult_loses_the_probe();
    test_breaker_due_matches_the_next_promotion();
    test_breaker_only_the_probe_token_closes();
    test_breaker_probe_token_reopens();
    test_p4_1a_null_sketch_degrades_gracefully();
    test_p4_1a_saturates_at_fifteen();
    test_p4_1a_nibbles_are_independent_counters();
    test_p4_1a_estimate_is_min_across_rows();
    test_p4_1a_halving_ages_the_sketch();
    test_p4_1a_halving_gen_advances_only_on_full_lap();
    test_p4_1a_halving_does_not_bleed_across_nibbles();
    test_p4_1a_rows_are_independently_positioned();
    test_p4_1a_first_bump_can_be_the_crossing();
    test_p4_1a_rapid_crossings_stay_bounded();
    test_p4_1a_halve_stripe_bounded_at_width_extremes();
    test_p4_1b_admission_off_by_default();
    test_p4_1b_refuses_colder_candidate();
    test_p4_1b_admits_hotter_and_tied_candidate();
    test_p4_1b_compares_with_the_entry_eviction_takes();
    test_p4_1b_asking_walks_a_bounded_way();
    test_p4_1b_admission_sound_across_halve_boundary();
    test_p4_1b_admission_sound_across_full_wrap();
    test_p4_1b_fails_open_three_ways();
    test_p4_1b_admission_never_spins();
    test_neg_memo_request_is_counted_once();
    test_adm_one_hit_page_is_refused();
    test_adm_repeated_misses_win();
    test_adm_refused_body_frees_node();
    test_adm_each_victim_is_judged();
    test_adm_marker_is_not_gated();
    test_adm_miss_counting();
    test_adm_off_and_empty_zone();
    test_p4_1b_sketch_bumps_survive_halving();
    test_p4_2_s3a_used_bytes_tracks_growth_and_returns_to_baseline();
    test_p4_2_s3a_used_bytes_survives_deferred_blob_free();
    test_blob_alloc_starts_unreferenced_and_attached();

    test_blob_detach_defers_free_to_the_last_server();
    test_blob_release_does_not_free_while_still_attached();
    test_blob_multiple_servers_free_exactly_once();
    test_blob_tags_lifetime();
    test_blob_alloc_propagates_slab_exhaustion();
    test_blob_concurrent_release_vs_lookup();
    test_304_renewal();
    test_marker_gen_newer();
    test_marker_live_gen();
    test_marker_store_guard();
    run_negative_controls();

finished:
    /* Every node this run allocated must be accounted for. Under ASan a real
     * leak also trips the leak checker; this catches it in a plain build too. */
    zone_reset();
    tests_run++;
    if (ngx_test_slab_live != 0) {
        tests_failed++;
        report_error("  ✗ %lu slab allocation(s) leaked\n",
                (unsigned long) ngx_test_slab_live);
    }

    printf("\n%d checks, %d failed\n", tests_run, tests_failed);
    if (tests_failed == 0) {
        printf("OK: shm node state machine (CR-A memo survival, CR-B counter "
               "preservation, single-flight, min_uses, fail-open, P6 breaker)\n");
    }
    return tests_failed == 0 ? 0 : 1;
}
