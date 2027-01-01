/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Module-INTERNAL declarations (MAINT-C3). Everything here is used from
 * exactly one .c file -- it moved out of ngx_http_cache_turbo_module.h to
 * separate what genuinely must be shared across translation units (the
 * public header) from what is private to a single one. Behaviour-preserving
 * split only: no logic changed, no symbol renamed, no storage class changed
 * beyond what the single-file usage already implied.
 *
 * Included by every module .c file, right after ngx_http_cache_turbo_module.h,
 * so each TU still sees exactly the declarations it saw before the split --
 * only the header that carries them changed.
 */

#ifndef NGX_HTTP_CACHE_TURBO_INTERNAL_H_INCLUDED_
#define NGX_HTTP_CACHE_TURBO_INTERNAL_H_INCLUDED_


#include "ngx_http_cache_turbo_module.h"


/* Resolve defaults only after location inheritance has completed. */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_selected_preset(ngx_http_cache_turbo_loc_conf_t *conf)
{
    return (conf->preset == NGX_CONF_UNSET)
           ? NGX_HTTP_CACHE_TURBO_PRESET_DEFAULT : conf->preset;
}

static ngx_inline time_t
ngx_http_cache_turbo_selected_retry_after(ngx_http_cache_turbo_loc_conf_t *conf)
{
    return (conf->breaker_retry_after != NGX_CONF_UNSET)
           ? conf->breaker_retry_after : conf->breaker_open;
}

#if (NGX_SSL)
#include <ngx_event_openssl.h>
#endif


/* ---- blob.c (SHA-256 digest + blob deserializer + exit_process; module.c
 * calls the digest/blob_validate helpers from many sites, so these are the
 * ONLY declarations here with external linkage that is not a whole-function
 * prototype) ---- */

typedef struct {
#if (NGX_SSL)
    EVP_MD_CTX  *md;
    ngx_int_t    ok;
#else
    ngx_md5_t    lo;
    ngx_md5_t    hi;
#endif
} ngx_http_cache_turbo_digest_t;

#if (NGX_SSL)
/* Worker-persistent digest ctx (see blob.c digest_init for the safety
 * argument). Defined in blob.c, freed by digest_release(); extern only so a
 * future second TU could inspect it, same visibility it had pre-split. */
extern EVP_MD_CTX  *ngx_http_cache_turbo_worker_md;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
/* C0: worker-persistent fetched EVP_MD* for SHA2-256, same lazy-create/
 * digest_release() lifecycle and single-threaded-worker safety argument as
 * ngx_http_cache_turbo_worker_md above (see blob.c digest_init). Guarded out
 * on pre-3.0 OpenSSL and on LibreSSL, neither of which has EVP_MD_fetch(). */
extern EVP_MD  *ngx_http_cache_turbo_worker_sha256;
#endif
#endif

/* Defined in blob.c. module.c's ngx_module_t registers
 * ngx_http_cache_turbo_process_exit (crawl.c), which stops the warm crawler
 * and then calls this. */
void ngx_http_cache_turbo_exit_process(ngx_cycle_t *cycle);

/* Frees the digest ctx of this process; a pool cleanup handler too. */
void ngx_http_cache_turbo_digest_release(void *data);

/* module.c's variant_hash()/varymark/varidx sites stream digests directly
 * (not through the one-shot ngx_http_cache_turbo_digest(), whose prototype
 * already lives in ngx_http_cache_turbo_module.h). */
void ngx_http_cache_turbo_digest_init(ngx_http_cache_turbo_digest_t *d);
void ngx_http_cache_turbo_digest_update(ngx_http_cache_turbo_digest_t *d,
    const void *data, size_t len);
ngx_int_t ngx_http_cache_turbo_digest_final(ngx_http_cache_turbo_digest_t *d,
    u_char out[32]) NGX_HTTP_CACHE_TURBO_MUST_CHECK;

/* Fixed little-endian wire accessors (STAB-4). module.c's key-fold
 * (put_u32) and body-filter/variant (blob_hdr_write, get_u16/32/64 via
 * blob_validate) sites call these directly. */
void ngx_http_cache_turbo_put_u16(u_char *p, uint16_t v);
void ngx_http_cache_turbo_put_u32(u_char *p, uint32_t v);
void ngx_http_cache_turbo_put_u64(u_char *p, uint64_t v);
uint16_t ngx_http_cache_turbo_get_u16(const u_char *p);
uint32_t ngx_http_cache_turbo_get_u32(const u_char *p);
uint64_t ngx_http_cache_turbo_get_u64(const u_char *p);
/* ngx_http_cache_turbo_blob_hdr_write()'s prototype needs
 * ngx_http_cache_turbo_blob_hdr_t, which is defined further down in this
 * header (the "layout group" for blob_hdr_t / blob_href_t / BLOB_* below);
 * declared there instead, next to ngx_http_cache_turbo_blob_validate() which
 * has the same dependency. */

/* Test-only observable, DEFINED in match.c (cookie_has()'s scan site,
 * MAINT-SPLIT moved it out of module.c) and read from module.c, which carries
 * its own `extern` immediately above that use — this one is redundant but
 * harmless. TEST_FAULTS-gated so the symbol only exists in a test build. */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
extern ngx_atomic_uint_t  ngx_http_cache_turbo_test_cookie_scans;
#endif


/* ---- presets.c (CMS auto-classify preset registry) ----
 *
 * ngx_http_cache_turbo_preset_t and its cookie-predicate struct are ALSO
 * defined verbatim in presets.c (inside its FUZZ-EXTRACT block), so the
 * generated fuzz .inc stays self-contained with no project-header include.
 * presets.c DOES include this header too (it needs the NGX_HTTP_CACHE_TURBO_
 * BACKEND_* bit constants that live in it), so it defines
 * NGX_HTTP_CACHE_TURBO_PRESETS_C first to suppress the typedef AND the
 * `extern ngx_http_cache_turbo_presets[]` declaration below -- a definition
 * needs neither a prior typedef (its own FUZZ-EXTRACT copy already supplied
 * one) nor a prior extern declaration in the same TU. Keep the two typedef
 * copies in sync if the layout ever changes. */

#ifndef NGX_HTTP_CACHE_TURBO_PRESETS_C

typedef struct ngx_http_cache_turbo_cookie_pred_s
               ngx_http_cache_turbo_cookie_pred_t;

#define NGX_HTTP_CACHE_TURBO_CVOP_NE        0   /* bypass when value != literal */
#define NGX_HTTP_CACHE_TURBO_CVOP_EQ        1   /* bypass when value == literal */
#define NGX_HTTP_CACHE_TURBO_CVOP_NONEMPTY  2   /* bypass when value is non-empty */

struct ngx_http_cache_turbo_cookie_pred_s {
    const char  *name_suffix;  /* cookie NAME must END with this (prefix-agnostic) */
    ngx_uint_t   op;           /* NGX_HTTP_CACHE_TURBO_CVOP_*                       */
    const char  *value;        /* literal compared against, NULL for NONEMPTY       */
};

typedef struct {
    ngx_uint_t           bit;
    const char *const   *cookies;  /* substrings in the request Cookie header */
    const char *const   *uris;     /* r->uri prefixes                         */
    const char *const   *args;     /* "name" (presence) or "name=value"       */
    const ngx_http_cache_turbo_cookie_pred_t  *cookie_preds;
    const char *const  *key_cookies;
    const char *const  *headers;   /* request header names, presence */
} ngx_http_cache_turbo_preset_t;

/* Non-static: module.c iterates it (auto_skip / auto_key sites). */
extern const ngx_http_cache_turbo_preset_t  ngx_http_cache_turbo_presets[];

#endif /* !NGX_HTTP_CACHE_TURBO_PRESETS_C */


/* ---- shm.c (used only within ngx_http_cache_turbo_shm.c) ---- */

ngx_http_cache_turbo_node_t *
    ngx_http_cache_turbo_shm_lookup(ngx_http_cache_turbo_zone_t *z,
        u_char *key_hash, uint32_t hash);

ngx_int_t ngx_http_cache_turbo_shm_store(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, u_char *data, size_t len,
    time_t fresh_ttl, time_t stale_ttl, u_char **stored_data);

/* C3: marker-specific store. Identical wire contract to _shm_store() above,
 * plus (atomically, under the SAME lock hold as the write): tag the resulting
 * node NGX_HTTP_CACHE_TURBO_NODE_MARKER and bump the zone's `markers` presence
 * counter iff this call just created the node fresh (a refresh of an already-
 * tagged marker does not bump it again). Called directly by
 * ngx_http_cache_turbo_marker_store() (vary.c), bypassing the l1 vtable on
 * purpose -- this bookkeeping is zone-shm-specific, not something a
 * hypothetical alternate L1 backend is asked to implement. With `guard` set it
 * returns NGX_DECLINED instead of replacing a live marker of a newer purge
 * generation. */
ngx_int_t ngx_http_cache_turbo_shm_store_marker(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, u_char *data, size_t len,
    time_t fresh_ttl, time_t stale_ttl, ngx_uint_t guard);
ngx_uint_t ngx_http_cache_turbo_marker_gen_newer(ngx_uint_t a, ngx_uint_t b);
ngx_uint_t ngx_http_cache_turbo_marker_live_gen(
    ngx_http_cache_turbo_node_t *ctn, time_t now, ngx_uint_t *gen);

/* Atomic decide-then-write store. See the L1 vtable `store_if` comment for
 * the return contract (NGX_OK / NGX_DECLINED / NGX_ERROR) and predicate
 * semantics. */
ngx_int_t ngx_http_cache_turbo_shm_store_if(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, u_char *data, size_t len,
    time_t fresh_ttl, time_t stale_ttl, ngx_uint_t predicate,
    u_char **stored_data);

/* P5-4: 304 freshening. See the L1 vtable `freshen` comment for the return
 * contract. */
ngx_int_t ngx_http_cache_turbo_shm_freshen(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash, const u_char *validated_blob,
    const ngx_str_t *headers, const u_char *body, size_t body_len,
    time_t now, time_t fresh_ttl, time_t stale_ttl, const ngx_str_t *tags);
/* Remember the resolved tag list of a blob the caller has pinned. An empty list
 * means "stored without tags". Best effort: without memory for the copy the
 * list stays unknown, and the page is then refreshed by a full fetch. */
void ngx_http_cache_turbo_blob_set_tags(ngx_http_cache_turbo_zone_t *z,
    u_char *data, const ngx_str_t *tags);
/* Whether the tag list of a pinned blob is known. A non-NULL `tags` receives
 * it, valid as long as the pin; the caller then holds the zone mutex. */
ngx_uint_t ngx_http_cache_turbo_blob_tags(const u_char *data, ngx_str_t *tags);
/* A background 304 brought no body and did not renew `blob`. Mark that generation
 * so the next refresh is unconditional, and release the refresh lease if it is
 * still the one with the token `owner`. */
void ngx_http_cache_turbo_shm_decline_renewal(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash, const u_char *blob, uint64_t owner);
/* Whether a 304 already failed to renew this pinned blob. */
ngx_uint_t ngx_http_cache_turbo_blob_renew_declined(const u_char *data);

/* Purge a single entry by key hash. Returns 1 if an entry was removed, 0 if
 * not present. */
ngx_int_t ngx_http_cache_turbo_shm_purge_key(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash);

/* Compare-and-delete counterpart of store()/store_if()'s stored_data token.
 * See the L1 vtable contract for ownership and return semantics. */
ngx_int_t ngx_http_cache_turbo_shm_purge_if_blob(
    ngx_http_cache_turbo_zone_t *z, u_char *key_hash, uint32_t hash,
    u_char *stored_data);

/* Purge a finite start-of-call entry budget. NGX_OK means the zone was empty
 * at the final lock-held observation; NGX_AGAIN means refill left entries.
 * *purged receives the exact number removed in either case. */
ngx_int_t ngx_http_cache_turbo_shm_purge_all(ngx_http_cache_turbo_zone_t *z,
    ngx_uint_t *purged);

/* Snapshot the zone's atomic stat counters into out (admin stats endpoint). */
void ngx_http_cache_turbo_shm_stats(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_stats_t *out);

/* Cold-miss single-flight claim (v10). Atomically (under the zone mutex)
 * decide whether this request regenerates the key or waits for someone else.
 * Returns CLAIM_WINNER (took/created the in-flight stub -- go to origin),
 * CLAIM_LOSER (someone else is in flight -- wait), or CLAIM_FRESH (a real
 * fresh entry raced in -- re-serve via lookup). lock_ttl bounds the stub.
 *
 * CTXRDR-ADOPT-LEASE: on CLAIM_WINNER, *owner receives the zone-wide token
 * identifying THIS request as the lease holder; it must be stored in the ctx
 * and handed back to unstub(). Set to 0 on every non-winner return. Callers
 * must not treat a past win as current ownership -- ask shm_owns().
 *
 * Requests use shm_claim_place(); this is the same claim without a reader. */
ngx_int_t ngx_http_cache_turbo_shm_claim(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, time_t lock_ttl, uint64_t *owner);

/* The same claim for a request that may not be able to use the cached page:
 * one made at another place (blob_elsewhere) or one the reader may not have
 * (entry_refused) counts as absent even while it is fresh. The page stays for
 * the requests that can use it. `place` or `reader` NULL: do not ask that.
 *
 * `found` is for a request that can go to the page's place and only wants the
 * claim because the page was stale at its lookup: when a page of that place,
 * with that status and for the same visitors, is fresh by now, the answer is
 * CLAIM_THERE. A page the reader may not have never gives it. NULL = no such
 * place. */
ngx_int_t ngx_http_cache_turbo_shm_claim_place(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, time_t lock_ttl, const u_char *place,
    ngx_uint_t flags, const ngx_http_cache_turbo_reader_t *reader,
    const ngx_http_cache_turbo_found_t *found, uint64_t *owner);

/* min_uses miss counter (v15). See the L1 vtable `count_miss` comment. Returns
 * NGX_OK when the key has reached min_uses (store-eligible — proceed to the
 * normal cold path) or NGX_DECLINED when it is still below the threshold (go to
 * the origin without storing). A real entry (len > 0) or an in-flight stub
 * always returns NGX_OK without counting — refreshes are never re-gated. */
ngx_int_t ngx_http_cache_turbo_shm_count_miss(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, ngx_int_t min_uses, time_t min_uses_window);

/* S231-PERF-MISSLOCKS: merged count_miss()+claim() for the min_uses>1 &&
 * cache_turbo_lock-on cold path -- one zone-mutex hold, one rbtree descent,
 * instead of the two each standalone call used to take back-to-back on the
 * same key with no park between them. See the definition in
 * ngx_http_cache_turbo_shm.c for the exact contract (this is NOT a new
 * behaviour -- it is count_miss() immediately followed by claim() when it
 * returns NGX_OK, byte-identical to calling them separately).
 *
 * *count_miss_rc receives count_miss()'s own NGX_OK/NGX_DECLINED. When it is
 * NGX_DECLINED, claim() was NOT invoked (matches the caller's pre-existing
 * short-circuit) and the ngx_int_t return value is not meaningful -- callers
 * must check *count_miss_rc first, exactly as they already check
 * count_miss()'s return before ever calling claim(). When *count_miss_rc is
 * NGX_OK, the return value is claim()'s own CLAIM_WINNER/LOSER/FRESH and
 * *owner / *fresh_data / *fresh_len are populated exactly as claim() would
 * have. On CLAIM_FRESH, *fresh_data is an ALREADY-REFERENCED blob pointer --
 * the PERF-7 refcount (ngx_http_cache_turbo_blob_acquire()) was taken inside
 * the same critical section that read it, before this function's internal
 * unlock, precisely because that refcount is what keeps the pointer valid
 * once the lock is gone. The caller OWNS that reference on any non-NULL
 * *fresh_data and MUST release it (ngx_http_cache_turbo_blob_release()) on
 * every path that does not hand it to ngx_http_cache_turbo_serve(). See the
 * definition's comment for the full pointer-by-pointer locking-window
 * argument. l2_neg_check is intentionally NOT part of this merge; see the
 * definition's comment for why. */
ngx_int_t ngx_http_cache_turbo_shm_resolve_miss(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, ngx_int_t min_uses, time_t min_uses_window,
    time_t lock_ttl, uint64_t *owner, ngx_int_t *count_miss_rc,
    u_char **fresh_data, size_t *fresh_len);

/* L2 negative memo (L13). See the L1 vtable `l2_neg_check` / `l2_neg_set`
 * comments. check returns NGX_DECLINED to SKIP the L2 GET (a live memo), NGX_OK
 * to consult L2 as usual; set records a memo and is best-effort. */
ngx_int_t ngx_http_cache_turbo_shm_l2_neg_check(ngx_http_cache_turbo_zone_t *z,
    u_char *key_hash, uint32_t hash);
void ngx_http_cache_turbo_shm_l2_neg_set(ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_vhost_slot_t *vhost,
    u_char *key_hash, uint32_t hash, time_t ttl);

/* COR-5(b) variant-index self-heal. Set or clear the varidx_pending bit on the
 * ENTRY node for key_hash (see the field comment on
 * ngx_http_cache_turbo_node_t). Best-effort: a missing node or a non-ENTRY node
 * is a no-op, because a pending re-issue only makes sense while the variant
 * body it indexes is still resident. Takes the zone mutex itself. */
void ngx_http_cache_turbo_shm_varidx_pending_set(
    ngx_http_cache_turbo_zone_t *z, u_char *key_hash, uint32_t hash,
    ngx_uint_t pending);


/* ---- redis.c (used only within ngx_http_cache_turbo_redis.c) ---- */

/* Build the tag-set key "<prefix>tag:<name>" into buf (must hold
 * prefix.len + sizeof("tag:")-1 + name_len). Returns bytes written. */
size_t ngx_http_cache_turbo_redis_tagkey(ngx_str_t *prefix, u_char *name,
    size_t name_len, u_char *buf);

/* Async write-through: fire-and-forget SET <key> <blob> PX <ms>. Copies
 * everything it needs into its own pool, never blocks the worker, and survives
 * the request being finalised. Best-effort: failures are logged, not fatal.
 * retain_ttl is the caller-computed L2 key lifetime (see the `set` slot doc
 * comment on ngx_cache_turbo_backend_s) -- this function no longer derives
 * it from fresh_ttl. Returns the `set` slot's launch verdict (NGX_OK sent,
 * NGX_DECLINED not attempted, NGX_ERROR dropped before the wire). */
ngx_int_t ngx_http_cache_turbo_redis_set(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    u_char *blob, size_t blob_len, time_t fresh_ttl, time_t retain_ttl,
    const ngx_http_cache_turbo_l2_store_ack_t *ack);

ngx_int_t ngx_http_cache_turbo_l2_track_store(ngx_pool_t *pool,
    ngx_http_cache_turbo_l2_store_ack_t **copy,
    const ngx_http_cache_turbo_l2_store_ack_t *ack);
void ngx_http_cache_turbo_l2_store_done(void *data, ngx_int_t rc);

/* Async fire-and-forget DEL <key>: drop an entry from L2 so a purge that
 * cleared L1 cannot be refilled from Redis (issue P6). Own pool, never blocks,
 * survives the request. No-op (NGX_OK) when L2 is disabled. NGX_ERROR when a
 * DEL was dropped before the wire (tag_add contract). */
ngx_int_t ngx_http_cache_turbo_redis_del(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key_hash);

/* Fire-and-forget DEL of an arbitrary raw key (e.g. an emptied tag set). The
 * key bytes are copied immediately, so the caller's buffer need not outlive the
 * call. No-op when L2 is disabled. */
void ngx_http_cache_turbo_redis_del_raw(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key, size_t key_len);

/* Tag index store: SADD "<prefix>tag:<name>" "<object L2 key>" + EXPIRE the tag
 * set to ttl seconds (refreshed each store). Async fire-and-forget. No-op when
 * L2 is disabled. */
ngx_int_t ngx_http_cache_turbo_redis_tag_add(
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash, u_char *name,
    size_t name_len, time_t ttl);

/* L9: as tag_add, but indexes up to MAX_TAGS names for one object in a SINGLE
 * pipelined op (one pool, one connection, one round trip) instead of one op per
 * tag. names[] must already be deduped and MAX_TAGS-bound by the caller; empty
 * entries are skipped. Same fire-and-forget semantics as tag_add. */
ngx_int_t ngx_http_cache_turbo_redis_tag_add_many(
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash, ngx_str_t *names,
    ngx_uint_t nnames, time_t ttl);

/* TODO-REDIS-PAGINATION: paginated SSCAN "<prefix>tag:<name>" cursor walk
 * (was a single SMEMBERS, which failed the whole purge once the set's reply
 * exceeded the 128 KiB bounded-iteration cap). Parks the request (count++) and
 * invokes cb ONCE PER PAGE with that page's members and walk == NULL, then
 * exactly once with no members to produce the response; finalizes with the rc
 * of that terminal call.
 *
 * An EMPTY page with a non-zero cursor never reaches cb at all -- read_sscan
 * invokes it only for nmembers > 0 -- so `nmembers == 0` unambiguously denotes
 * the terminal call.
 *
 * ⚠ On the TERMINAL call, walk is non-NULL only when the walk actually ran
 * (it carries status/pages/deadline/blocks). A transport failure before any
 * page landed also invokes cb exactly once, with no members AND walk == NULL --
 * pinned by the zero-byte fill test in ci/tests/unit/test_error_helpers.c. A
 * consumer MUST therefore NULL-check walk before dereferencing it, and treat a
 * NULL walk on the terminal call as "the enumeration failed outright".
 *
 * ⚠ SSCAN's completeness is weaker than SMEMBERS': a member present for the
 * whole walk is returned at least once, but a member SADDed mid-walk may be
 * MISSED and any member may be returned MORE THAN ONCE. The per-page callback
 * must therefore be idempotent. Rationale in redis.c's redis_sscan().
 *
 * Returns:
 *   NGX_DONE  - parked; caller must return NGX_DONE
 *   NGX_ERROR - could not start (L2 disabled or connect failed); caller
 *               produces its own response. */
ngx_int_t ngx_http_cache_turbo_redis_sscan(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *name, size_t name_len,
    ngx_http_cache_turbo_redis_members_pt cb, void *data);

/* Cross-node single-flight (v4-2): async SET <lockkey> <owner> NX PX <ttl*1000>.
 * Parks the request (count++, NGX_AGAIN) until the reply lands, then sets
 * ctx->lock_done + ctx->lock_result (NGX_OK = acquired) and resumes the phase
 * engine. Returns NGX_AGAIN (parked) or NGX_DECLINED (L2 off / could not start;
 * caller proceeds as single-box). */
ngx_int_t ngx_http_cache_turbo_redis_lock(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx,
    time_t ttl);

/* Clear the whole L2 keyspace for this prefix (v4-2): parked SCAN MATCH
 * <prefix>* cursor loop, DEL each match, then cb(r, data, NULL, 0) emits the
 * response. Unlike redis_sscan this walk deletes each page ITSELF, so cb is
 * TERMINAL-ONLY: it is invoked exactly once, when the cursor reaches 0 or the
 * walk fails, never per page. An empty page with a non-zero cursor simply
 * continues the loop.
 * Returns NGX_DONE (parked) or NGX_ERROR (L2 off / could not start). */
ngx_int_t ngx_http_cache_turbo_redis_scan_del(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_redis_members_pt cb, void *data);



/* ---- MAINT-C3b: types/macros used from exactly one .c file ---- */

/* USE_STALE bitmask (module.c only) */
/*
 * cache_turbo_use_stale <off | error | timeout | http_403 | http_404 |
 *                         http_429 | http_500 | http_502 | http_503 |
 *                         http_504> ... Bitmask of which upstream response
 * classes are allowed to fall back to a stale cached copy, mirroring nginx's
 * own `proxy_cache_use_stale` vocabulary. Read on the request path by
 * ngx_http_cache_turbo_use_stale_triggers(), which gates the stale-if-error
 * rewrite in ngx_http_cache_turbo_header_filter() (S4.2).
 *
 * Bits are `ull` and the carrier is ngx_uint_t, same convention as
 * backend_presets above -- an unsuffixed literal at/above bit 31 would be
 * `unsigned int` and get truncated by promotion into a 64-bit mask.
 *
 * ⚠ `error` and `timeout` are NOT nginx-equivalent here, and the difference is
 * a known limitation rather than an oversight. In nginx these are
 * communication-failure classes inherited from proxy_next_upstream: `error`
 * means the connection failed/reset, `http_502` means the upstream really
 * answered 502. They are distinct conditions.
 *
 * This module cannot make that distinction. Its only observation point is
 * ngx_http_cache_turbo_header_filter, which sees r->headers_out.status and
 * nothing else -- there is no NGX_HTTP_UPSTREAM_FT_* state, no peer status, no
 * upstream failure provenance reachable from a header filter. By the time this
 * module runs, a refused connection and a genuine upstream 502 are the same
 * 502, and a timeout and a genuine 504 are the same 504.
 *
 * Consequence, which S4.2 must NOT paper over: with a status-only consumer,
 * `error` and `http_502` match the same set of responses, as do `timeout` and
 * `http_504`. An operator asking for `error` alone will also get stale serves
 * on a real upstream 502. The tokens exist for vocabulary compatibility with
 * proxy_cache_use_stale, not for behavioural parity.
 *
 * They carry their own bits so the parser records what the operator wrote and a
 * future consumer that DOES have provenance (e.g. one reading upstream state
 * rather than the final status) can honour the distinction without a config
 * break. Until such a consumer exists, treat ERROR as equivalent to HTTP_502
 * and TIMEOUT as equivalent to HTTP_504, and document the collapse rather than
 * claiming a fidelity this trigger site cannot deliver.
 *
 * `off` is exclusive: it is only accepted alone (any token alongside it is a
 * config error), and it means an EMPTY mask, not "keep default."
 *
 * DEFAULT (see ngx_http_cache_turbo_merge_loc_conf): HTTP_500 | HTTP_502 |
 * HTTP_503 | HTTP_504 | ANY_5XX. Today's only trigger site
 * (ngx_http_cache_turbo_header_filter) is unconditional on
 * `status >= NGX_HTTP_INTERNAL_SERVER_ERROR && status <= 599` -- i.e. EVERY
 * 5xx, not just the four named ones (506, 507, 508, 510, 511, ... are all
 * covered today). The four HTTP_5xx bits alone would silently narrow that on
 * the day S4.2 wires the read side, so ANY_5XX is a fifth bit carrying "every
 * other 5xx not already named by one of the four explicit bits" -- the merge
 * default sets all five bits, together reproducing "any 5xx" byte-for-byte.
 * ANY_5XX is deliberately NOT settable directly from the config vocabulary
 * (there is no `any_5xx` token): it exists solely so the default can be
 * expressed as a sum of named bits without the parser having to special-case
 * "no directive configured" as anything other than the ordinary UNSET/merge
 * path every other directive in this file already uses.
 */
/* P5-5: ERROR/TIMEOUT now discriminate a genuine TRANSPORT failure (connect
 * refused, DNS failure, upstream timeout -- nginx never received a parseable
 * response) from an origin that is up and explicitly answered 502/504 itself.
 * The trigger reads this off r->upstream->state->header_time: nginx sets it
 * to (ngx_msec_t) -1 at connect and overwrites it with a real elapsed value
 * ONLY after a response header was actually parsed (ngx_http_upstream.c,
 * ngx_http_upstream_process_header()); a synthesized failure status never
 * reaches that line, so -1 survives to the header filter. HTTP_502/HTTP_504
 * are unaffected and keep matching the status alone regardless of origin
 * provenance -- an operator who wants "any 502" still gets it from http_502;
 * error/timeout alone now mean "only when nginx never heard back at all". */
#define NGX_HTTP_CACHE_TURBO_USE_STALE_ERROR      0x01ull /* transport failure only, folded onto 502 */
#define NGX_HTTP_CACHE_TURBO_USE_STALE_TIMEOUT    0x02ull /* transport failure only, folded onto 504 */
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_403   0x04ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_404   0x08ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_429   0x10ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_500   0x20ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_502   0x40ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_503   0x80ull
#define NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_504   0x100ull
/* "any other 5xx" -- see comment above. Kept well clear of the named bits and
 * of any future sentinel (backend_presets' NONE sentinel lives at bit 63; this
 * mask has no sentinel of its own, so there is no collision to avoid there,
 * but the gap still documents that this bit is not a real HTTP status). */
#define NGX_HTTP_CACHE_TURBO_USE_STALE_ANY_5XX    0x200ull

#define NGX_HTTP_CACHE_TURBO_USE_STALE_DEFAULT \
    (NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_500 \
     | NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_502 \
     | NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_503 \
     | NGX_HTTP_CACHE_TURBO_USE_STALE_HTTP_504 \
     | NGX_HTTP_CACHE_TURBO_USE_STALE_ANY_5XX)

/* backend preset bits WORDPRESS..CALIBREWEB (module.c only) */
/*
 * Auto-classify CMS backend presets (distinct from the stale-window PRESET_*
 * above). A bitmask in loc_conf->backend_presets; each bit pulls in one row of
 * the preset registry (cookie/URI/arg dynamic-surface rules).
 *
 * EVERY preset is opt-in — you name the backends you actually run. There is no
 * `generic` / `auto` union, and deliberately so. It used to mean
 * WORDPRESS|WOOCOMMERCE|JOOMLA, and it was never a safe default:
 *
 *   - it never covered every backend, so `auto` on a Drupal or XenForo site
 *     silently enabled no rules for it at all;
 *   - WOOCOMMERCE inside it leaves /wp-admin/ cacheable unless stacked with
 *     WORDPRESS — a union whose members you must know how to combine is not a
 *     default;
 *   - JOOMLA inside it had no complete frontend-session rule, so `auto` on a
 *     Joomla site LOOKED like it protected every logged-in user and did not.
 *
 * Both spellings are now rejected at config parse (see cache_turbo_backend).
 *
 * The other reason no union is safe: most of these presets have generic-English
 * dynamic URIs — /login, /register, /contact, /misc (xenforo), /login, /signup,
 * /posts (discourse), /user, /admin, /node (drupal), /index.php (mediawiki) —
 * which an unrelated site may legitimately serve as perfectly cacheable pages.
 * Enabling one you do not run punches holes in your own cache.
 *
 * WIDTH: the bits are `ull` and the mask field is ngx_uint_t (64-bit on every
 * platform this module targets; nginx defines it as uintptr_t). The run was
 * 32-bit until it filled up at 31 presets + the NONE sentinel — a 32nd preset
 * would have aliased NONE and been silently invisible, because HAS_BACKEND()
 * masks NONE out. Keep every literal suffixed `ull`: an unsuffixed 0x80000000
 * is `unsigned int`, and the promotion in `mask & ~BIT` would then clear the
 * high half of a 64-bit mask on a plain-int operand. There is room for 63
 * presets; NONE is pinned to bit 63, the far end, so the preset run can grow
 * contiguously from bit 0 without ever colliding with it again.
 */
#define NGX_HTTP_CACHE_TURBO_BACKEND_WORDPRESS    0x0001ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_WOOCOMMERCE  0x0002ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_JOOMLA       0x0004ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_XENFORO      0x0008ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_DISCOURSE    0x0010ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_PHPBB        0x0020ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_DRUPAL       0x0040ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_MEDIAWIKI    0x0080ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_MAGENTO      0x0100ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_GHOST        0x0200ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_WAGTAIL      0x0400ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_KIRBY        0x0800ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_SHOPWARE6    0x1000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_TYPO3        0x2000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_INVISION     0x4000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_SMF          0x8000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_VANILLA      0x10000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_PUNBB        0x20000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_PHORUM       0x40000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_YABB         0x80000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_MYBB         0x100000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_VBULLETIN    0x200000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_TEXTPATTERN  0x400000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_BLUDIT       0x800000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_SPIP         0x1000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_BUGZILLA     0x2000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_MANTISBT     0x4000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_PLONE        0x8000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_UMBRACO      0x10000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_DOTCLEAR     0x20000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_WIKIJS       0x40000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_REDMINE      0x80000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_FLARUM       0x100000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_OPENCART     0x200000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_NEXTJS       0x400000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_SERVARR      0x800000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_CALIBRE      0x1000000000ull
#define NGX_HTTP_CACHE_TURBO_BACKEND_CALIBREWEB   0x2000000000ull

/* ST_/SR_ serve outcome + reason enums (module.c only) */
/* Per-request serve outcome (ctx.status), surfaced by $cache_turbo_status.
 * Tokens mirror nginx $upstream_cache_status (HIT/MISS/EXPIRED/STALE/BYPASS).
 * MISS is 0 so a pcalloc'd ctx defaults to it; the serve/bypass/expired paths
 * override. EXPIRED = a cached entry was found past its serveable window and
 * refetched (NOT a cold miss, NOT only-if-cached-504 which stays MISS).
 * Keep ngx_http_cache_turbo_status_str() in the .c in sync with these. */
#define NGX_HTTP_CACHE_TURBO_ST_MISS     0
#define NGX_HTTP_CACHE_TURBO_ST_HIT      1
#define NGX_HTTP_CACHE_TURBO_ST_STALE    2
#define NGX_HTTP_CACHE_TURBO_ST_BYPASS   3
#define NGX_HTTP_CACHE_TURBO_ST_EXPIRED  4

/* S7.2: unfolded per-request serve reason, surfaced by
 * $cache_turbo_serve_reason. Unlike ctx.status/$cache_turbo_status (which
 * folds every non-HIT reason to STALE for $upstream_cache_status
 * compatibility and MUST keep doing so), this enum keeps the caller-supplied
 * reason distinct. NONE is 0 so a pcalloc'd ctx defaults to it (never
 * engaged / not yet decided -> "-" via not_found, same as status).
 * Keep ngx_http_cache_turbo_serve_reason_str() in the .c in sync. */
#define NGX_HTTP_CACHE_TURBO_SR_NONE            0
#define NGX_HTTP_CACHE_TURBO_SR_FRESH           1
#define NGX_HTTP_CACHE_TURBO_SR_STALE           2
#define NGX_HTTP_CACHE_TURBO_SR_STALE_IF_ERROR  3
#define NGX_HTTP_CACHE_TURBO_SR_STALE_BREAKER   4
#define NGX_HTTP_CACHE_TURBO_SR_BREAKER_503     5
#define NGX_HTTP_CACHE_TURBO_SR_LOCK_503        6


/* VARY_* normalize-vary bits (module.c only) */


/*
 * Vary-aware normalize suffix (v3-4). Bitmask in loc_conf.normalize_vary chosen
 * by `cache_turbo_normalize_vary encoding device`. ENCODING appends an
 * Accept-Encoding class (br/gzip/identity); DEVICE appends a User-Agent device
 * class (mobile/desktop). Off by default so v3-1 keys are unchanged.
 */
#define NGX_HTTP_CACHE_TURBO_VARY_ENCODING  0x1
#define NGX_HTTP_CACHE_TURBO_VARY_DEVICE    0x2
/* auto-Vary (v11 other half): the same bits also drive the automatic variant
 * key derived from a response `Vary:` header (cache_turbo_auto_vary). LANG keys
 * on the Accept-Language tag with the highest weight, lowercased
 * (`en-US,en;q=0.9` -> "en-us"), or
 * with `cache_turbo_vary_language primary` on at most eight bytes of its primary
 * subtag ("en"); a header without a tag folds to the empty class, it is not
 * skipped (see lang_class in ngx_http_cache_turbo_vary.c); ORIGIN keys on the
 * raw Origin value (a CORS security boundary — folding it would let one
 * origin's response serve another's CORS headers, so it stays raw by design).
 * Only this safe whitelist is honoured — Vary: * / Cookie / Authorization make
 * the response uncacheable instead (cross-user poisoning/leak guard). */
#define NGX_HTTP_CACHE_TURBO_VARY_LANG      0x4
#define NGX_HTTP_CACHE_TURBO_VARY_ORIGIN    0x8

/* Worst-case suffix bytes: "\x1Fae=identity" (12) + "\x1Fdev=desktop" (12). The
 * delimiter is the raw 0x1F (US) byte. A key built from decoded values can hold
 * it too; ngx_http_cache_turbo_key_escape() covers that and leaves this suffix
 * form as it is. */
#define NGX_HTTP_CACHE_TURBO_VARY_SUFFIX_MAX  32

/* R3-1: default cap on the number of kept (post-strip) query params
 * $cache_turbo_normalized_args will sort. The sort is an insertion sort, so the
 * cost is O(n^2) on a path that runs BEFORE the cache lookup -- a hit cannot absorb it -- and `kept` is bounded
 * only by r->args.len (~8k via large_client_header_buffers). Measured on this
 * shape at -O2, reverse-sorted worst case: 32 params 0.003 ms, 64 0.011 ms,
 * 128 0.041 ms, 1000 2.06 ms, 4000 23 ms of single-threaded worker CPU per
 * unauthenticated request. 64 is the knee. Overridable per location with
 * `cache_turbo_normalize_max_args N`; 0 = unlimited. */
#define NGX_HTTP_CACHE_TURBO_NORMALIZE_MAX_ARGS_DEFAULT  64

/* blobref_t + CT_BLOBREF (shm.c only, layout pair kept together) */
/* PERF-7: reference header prefixed to every slab-allocated response body so a
 * cache HIT can serve the blob DIRECTLY out of shm (zero-copy) instead of
 * memcpy'ing it into r->pool under the zone mutex. `data` (below) points at the
 * blob bytes that follow this header; the header is recovered with CT_BLOBREF().
 *
 * Lifetime: while a request serves a blob its output buffer points into the
 * slab, so the buffer must outlive eviction/refresh by another worker.
 *
 * C1: `refs` counts EVERY owner, and the owning node is one of them — a fresh
 * blob starts at refs == 1 (the node's own reference, taken by blob_alloc) and
 * each in-flight zero-copy server adds one on top (blob_acquire). The slab is
 * freed by whoever takes refs from 1 to 0, and by nobody else. That single
 * atomic transition is the WHOLE arbitration: exactly one decrementer can
 * observe it, so there is no second party to agree with and no window in which
 * a freed header must be re-read.
 *
 * That biasing is what keeps blob_release()'s ARBITRATION off the zone mutex:
 * the decrement that decides the outcome is a lone atomic, and every caller but
 * the last returns without touching the lock. Only the terminal refs 1 -> 0 arm
 * takes it, to free the slab and discharge used_bytes -- so blob_release() MAY
 * take the zone mutex, and a caller already holding it must never call it
 * (ngx_shmtx is not recursive; see blob_ref_cleanup()'s ordering rule). The
 * obvious two-field alternative — drop the count, then consult `detached` to
 * decide whether to free — cannot be made safe at any memory ordering: the
 * consult must happen after the decrement (by then a concurrent evictor that
 * saw refs == 0 may already have freed the header: use-after-free) or before it
 * (and then an evictor that detaches in between leaves nobody to free it: leak).
 * Both parties would have to agree on a decision spread over two words; one
 * biased counter removes the disagreement instead of ordering it.
 *
 * `detached` is no longer part of that decision. It is the human- and
 * test-readable marker that the owning node has dropped this buffer (evict /
 * refresh / purge), written under shpool->mutex by blob_node_release() BEFORE
 * it drops the node's reference — after that decrement the header may be freed
 * by a concurrent last server, so nothing may touch it again on that arm.
 *
 * `renew_declined` records that a background 304 failed to renew this buffer, so
 * the next refresh asks for a full response. Living here rather than in the node
 * ties it to one stored generation: every store or renewal allocates a new
 * buffer, which starts clear.
 *
 * `tags` is the page's resolved cache_turbo_tag list, space-separated, in its
 * own slab allocation. A 304 does not have to repeat the tag header, so the
 * renewal takes the tags from here. It never reaches the L2 blob. tags_known
 * with tags_len 0 is a page stored without tags; tags_known 0 is a page whose
 * tags this zone has not seen (filled from L2, or no memory for the list).
 * Written at most once per blob, under the mutex, then immutable. Unlike
 * `bytes` it can be written after the blob is published, so whoever frees the
 * blob reads it only after winning the 1 -> 0 transition.
 *
 * `refs` is therefore the only field mutated outside shpool->mutex, and every
 * mutation of it is an ngx_atomic_fetch_add(). `detached`, `renew_declined`,
 * `bytes` and the tag fields are written under the mutex while the writer still
 * holds a reference, and read only by an owner (which pins the header) or by
 * the thread that just won the 1 -> 0 transition (which owns it outright). */
typedef struct {
    ngx_atomic_t             refs;       /* owners: node + in-flight servers */
    uint32_t                 detached;   /* owning node dropped this buffer  */
    uint32_t                 renew_declined; /* a 304 failed to renew it    */
    uint32_t                 l2_store_state; /* initial L2 publication    */
    uint64_t                 revision;   /* immutable local generation      */
    uint32_t                 tags_known; /* tags/tags_len are valid          */
    uint32_t                 tags_len;   /* bytes at tags, 0 = no tags       */
    u_char                  *tags;       /* own slab allocation, or NULL     */
    /* P4-2-s3a: total slab bytes charged for this allocation (header + blob),
     * recorded at alloc so the DEFERRED free path (blob_release, running from a
     * request-pool cleanup long after the owning node is gone) can discharge the
     * exact amount it charged. Deriving it from the node's `len` is not an
     * option there: the node may already have been freed. */
    ngx_uint_t               bytes;      /* charged slab bytes (hdr + blob)  */
} ngx_http_cache_turbo_blobref_t;


/* A new page asking for memory in a zone with admission=on. shm_alloc() sets
 * `refused` when the page is asked for less often than the entry it would have
 * to evict. */
typedef struct {
    uint32_t                 hash;      /* crc32 of the page's key           */
    ngx_uint_t               refused;
} ngx_http_cache_turbo_candidate_t;

#define CT_BLOBREF(data)                                                       \
    ((ngx_http_cache_turbo_blobref_t *)                                        \
        ((u_char *) (data) - sizeof(ngx_http_cache_turbo_blobref_t)))

/* NODE_ / SEG_ node-kind and LRU-segment enums (shm.c only) */
/* L1 node kind (L13-fix). What the node HOLDS -- the single authority, replacing
 * the old ad-hoc `len == 0 && data == NULL` shape sniffing. Every guard that used
 * to infer a node's role from its shape now reads `kind` instead.
 *
 * ⚠ ORTHOGONAL TO `refreshing`. A node's kind says what it holds; `refreshing`
 * says whether a single-flight regen is in the air for it. BOTH kinds can be
 * refreshing: an ENTRY refreshes while still serving its stale body (the v8
 * background-update dice, module.c), and a COUNTER refreshing is what the rest
 * of the code calls a STUB. So "is this a stub?" is exactly
 * `kind == COUNTER && refreshing`, never a shape test.
 *
 * History: stub / negative memo / min_uses counter were three meanings overloaded
 * onto one body-less shape, disambiguated by a different field at each site. Five
 * confirmed defects (Codex #1/#4/#5, CodeRabbit CR-A/CR-B on PR #77) were all
 * sites that picked the wrong disambiguator. See memory issues.md 2026-07-19. */
#define NGX_HTTP_CACHE_TURBO_NODE_ENTRY    0  /* holds a body (len > 0)        */
#define NGX_HTTP_CACHE_TURBO_NODE_COUNTER  1  /* no body: min_uses counter
                                               * and/or L13 negative memo, and
                                               * (when refreshing) the v10
                                               * cold-miss stub               */
#define NGX_HTTP_CACHE_TURBO_NODE_MARKER   2  /* C3: an auto-Vary L1 marker
                                               * (ngx_http_cache_turbo_marker_store()).
                                               * Stored through the SAME l1
                                               * store path as an ENTRY and
                                               * carries a tiny body (the
                                               * [bits][gen] pair), but is
                                               * retagged from ENTRY to MARKER
                                               * by ngx_http_cache_turbo_shm_
                                               * store_marker() right after
                                               * every create/refresh so free
                                               * sites can gate the zone-wide
                                               * `markers` presence counter on
                                               * kind alone, matching the
                                               * disambiguation this field
                                               * exists for -- see its own
                                               * comment above. A guard whose
                                               * pre-C3 intent was "this node
                                               * holds real content" (l2_neg_set)
                                               * must treat MARKER the same as
                                               * ENTRY; a guard whose intent was
                                               * "this is a genuinely servable
                                               * HTTP response" (touch_lru's
                                               * promotion, sie_live, freshen,
                                               * store_if, count_miss,
                                               * varidx_pending_set) is correctly
                                               * ENTRY-only and MUST NOT widen --
                                               * none of those are ever called
                                               * with a marker's key_hash (see
                                               * PR body for the callsite audit).
                                               */

/* S8 segmented-LRU segment ids. See the `seg` field below for why PROBATION
 * must stay 0. ci/tests/unit/extract_shm.sh pins both values. */
#define NGX_HTTP_CACHE_TURBO_SEG_PROBATION  0  /* on &sh->lru               */
#define NGX_HTTP_CACHE_TURBO_SEG_PROTECTED  1  /* on &sh->lru_protected     */

/* blob_hdr_t + BLOBF_BREAKER_ONLY + blob_href_t + BLOB_MAGIC/VERSION/HDR_WIRE/CREATED_MIN (module.c only, layout group kept together) */
/*
 * Serialised cache blob layout (one contiguous slab allocation):
 *
 *   [ 92-byte fixed wire header (see ngx_http_cache_turbo_blob_hdr_write) ]
 *   [ nheaders * { u8 role, u32 name_len, name, u32 val_len, value } ] (u32 LE)
 *   [ body bytes ]
 *
 * The header block lets us restore Content-Type and any other response
 * headers on a cache hit, so cached responses are byte-identical to origin.
 *
 * created/fresh_ttl/stale_ttl/sie_ttl carry the object's ORIGINAL freshness so
 * an L2 hit can rebuild L1 with the remaining lifetime instead of resetting it
 * to the location default — without these, every L2 hit would re-promote a stale
 * object as fresh and it could live forever (and per-status/upstream TTLs would
 * be lost across the L2 round-trip). sie_ttl (RFC-2 stale-if-error, CTB4) is the
 * absolute serve-on-origin-error window from creation (fresh + stale-if-error N);
 * 0 = no serve-on-error past the normal stale window.
 *
 * STAB-4: the wire header is a FIXED little-endian, 92-byte, padding-free
 * layout (NOT this struct's native ABI) written/read only via the
 * blob_hdr_write/blob_validate helpers in module.c — so the on-disk format is
 * independent of compiler struct padding and host endianness. This struct is
 * the in-memory PARSED form; its field order/size is irrelevant to the wire. A
 * single ngx_http_cache_turbo_blob_validate() fully validates
 * magic+version+all length fields+the TLV header walk in one place, so a
 * malformed L2 blob is rejected BEFORE it is inserted into L1 (the old inline
 * parse stored first, then serve() failed = a poisoned L1 slot).
 *
 * Wire offsets (little-endian):
 *   0  u32 magic     ("CTB6")    16  u32 headers_len   32  u32 fresh_ttl
 *   4  u16 version   (= 6)       20  u32 body_len      36  u32 stale_ttl
 *   6  u16 flags     (BLOBF_*)   24  s64 created       40  u32 sie_ttl
 *   8  u32 status    12 u32 nheaders
 *  44  u8  date_len  (== 29)     45  u8[29] date       74  u8[16] place
 *  90  u16 reserved  (0)                               92  = header size
 *
 * CTB5 / PERF-AUD2-02: `date` holds the RFC-1123 rendering of `created`, as
 * ngx_http_time() would produce it -- the exact 29 bytes
 * ngx_http_cache_turbo_restore_response_finalize() emits as the response's
 * Date header. `created` is fixed for the blob's life, so those bytes are
 * byte-identical on every hit of that entry; rendering them once at store
 * time turns a per-hit ngx_http_time() + ngx_pnalloc(29) into a memcpy of a
 * field that is already in the cache line the validator just read.
 *
 * ⚠ NOT TRUSTED OFF THE WIRE. An L2 writer we do not control can put any 29
 * bytes here, and the restore path emits them verbatim as a response header
 * value -- i.e. the same response-splitting primitive AUD-HDR1 exists to
 * close. ngx_http_cache_turbo_blob_validate() therefore checks date_len == 29
 * AND that every one of the 29 bytes is a printable non-CTL ASCII character
 * (0x20..0x7E, excluding CR/LF/NUL by construction) before the blob is
 * accepted at all. A blob failing either check is a MISS, exactly like a bad
 * magic.
 *
 * `place` says where in the configuration the page was made: a digest of the
 * server and the location, or of the server and the URI after an internal
 * redirect (see ngx_http_cache_turbo_place_digest()). A page is served only to
 * a request that is at the same place, because each place can have its own
 * access rules (see ngx_http_cache_turbo_blob_elsewhere()). All zeros means
 * "not known" and matches no request. Auto-Vary markers are not pages and carry
 * zeros.
 *
 * CTB5 / PERF-AUD2-03: each TLV entry is prefixed by a one-byte ROLE tag
 * (NGX_HTTP_CACHE_TURBO_HROLE_*) recording what the store path already knew
 * about that header's identity. restore_response_headers() switches on the
 * tag instead of running up to three ngx_strncasecmp (Content-Type / ETag /
 * Last-Modified) per stored header per hit. The tag is a HINT about a name
 * the blob also carries verbatim: an out-of-range tag is rejected by the
 * validator, and an in-range but WRONG tag can only mis-file a header the
 * blob already contains -- it cannot inject one, and the name bytes still
 * travel and are still emitted. Minimum TLV entry size is therefore 9 bytes
 * (role + two u32 lengths), not 8.
 *
 * S232-BYPASS-STALE: the u16 at offset 6 was reserved-and-always-0; it now
 * carries BLOBF_* bits. This is NOT a wire-layout change (the field was
 * already in the (then 44-byte) header, already written as 0 and already
 * skipped by every reader), so magic/version are deliberately NOT bumped and
 * no keyspace turnover happens -- see the NOTE on BLOB_VERSION below for that
 * rule. An old CTB4 blob reads back flags = 0, which is exactly "no bits set".
 */
typedef struct {
    uint32_t                 magic;       /* 0x43544236 = "CTB6"            */
    uint32_t                 version;
    uint32_t                 nheaders;
    uint32_t                 headers_len; /* bytes of the header block      */
    uint32_t                 body_len;
    uint32_t                 status;
    int64_t                  created;     /* unix time (s) the blob was made */
    uint32_t                 fresh_ttl;   /* freshness seconds from created  */
    uint32_t                 stale_ttl;   /* total serveable window (>=fresh) */
    uint32_t                 sie_ttl;     /* abs serve-on-error window; 0=none */
    uint32_t                 flags;       /* BLOBF_* bits (wire u16 at off 6) */
    const u_char            *place;       /* PLACE_LEN bytes: where the page was
                                           * made. Points into the blob like
                                           * date; NULL writes zeros         */
    /* CTB5 / PERF-AUD2-02: points INTO the caller's blob buffer at the
     * validated 29-byte rendered Date field (same lifetime as the blob, no
     * copy -- exactly like blob_href_t's name/val). Never NULL on a blob
     * blob_validate() accepted: the field is mandatory in CTB5 and its length
     * and charset are checked there. NOT part of the wire layout; this is the
     * parsed form. */
    const u_char            *date;
} ngx_http_cache_turbo_blob_hdr_t;

/*
 * S232-BYPASS-STALE: this entry may ONLY be served by the pre-origin circuit
 * breaker gate, while the breaker is OPEN. It is permanently unreachable on the
 * normal hit path regardless of its age or TTLs -- the same "stored but only
 * the breaker can serve it" property an EXPIRED entry has (module.c, the L1
 * breaker-arm site), except it holds from the moment of the store rather than
 * being reached by ageing out.
 *
 * ⚠ This bit is the ENTIRE safety argument for cache_turbo_bypass_stale_uri.
 * The URIs an operator opts in are ones they had otherwise excluded from the
 * cache; storing them is only acceptable because nothing on the normal path can
 * reach the stored copy. Any code that serves a blob WITHOUT consulting this
 * bit reintroduces a cross-user disclosure on exactly those URIs. Grep for
 * BLOBF_BREAKER_ONLY before adding a new serve site.
 */
#define NGX_HTTP_CACHE_TURBO_BLOBF_BREAKER_ONLY  0x0001

/*
 * P3-2: this blob's body is the ORIGIN's own pre-compressed bytes (the origin
 * sent a non-identity Content-Encoding and cache_turbo_key_encoded_origin let
 * us capture it instead of refusing, forcing VARY_ENCODING so the object is
 * stored under an ae-class variant key). The coding itself is packed into the
 * 2-bit NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_MASK field alongside this bit.
 *
 * ⚠ Like BLOBF_BREAKER_ONLY, this bit is the ENTIRE safety argument for
 * cache_turbo_key_encoded_origin: vary.c:196-201 records a REAL prior bug
 * where a zstd-only client read an identity entry because the variant hash
 * alone did not keep classes apart. This bit is belt-and-braces on top of the
 * variant key, not instead of it -- the one chokepoint every serve path goes
 * through (ngx_http_cache_turbo_serve() and ngx_http_cache_turbo_sie_rewrite(),
 * both read the flags straight off the wire header before any header replay)
 * MUST refuse to serve a stamped blob unless the requesting client's
 * Accept-Encoding actually accepts the packed class. Grep for
 * BLOBF_ORIGIN_ENCODED before adding a new serve site.
 */
#define NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED  0x0002

/* 2-bit ae-class enum packed into the blob flags u16. A non-identity class is
 * valid iff BLOBF_ORIGIN_ENCODED is set; blob_validate() rejects either
 * half-state because restore reconstructs Content-Encoding from this stamp.
 * Bits 2-3 of the u16 (mask 0x000C, shift 2).
 * Mirrors the same zstd > br > gzip priority ngx_http_cache_turbo_ae_class()
 * uses for the request-side variant key, so the class the object was stored
 * under and the class checked on serve are the same enum. */
#define NGX_HTTP_CACHE_TURBO_AE_CLASS_IDENTITY  0
#define NGX_HTTP_CACHE_TURBO_AE_CLASS_GZIP      1
#define NGX_HTTP_CACHE_TURBO_AE_CLASS_BR        2
#define NGX_HTTP_CACHE_TURBO_AE_CLASS_ZSTD      3
#define NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_SHIFT  2
#define NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_MASK   0x000C

/*
 * P3-4: the stored response carried an RFC 9111 SS3.5 shared-cache reuse
 * authorisation (Cache-Control: public / s-maxage / must-revalidate) at STORE
 * time, so it may be reused for a request that carries Authorization when
 * cache_turbo_serve_authorized is on. Bit 4 of the u16 (the AE-class field
 * occupies bits 2-3).
 *
 * Recorded on the blob rather than re-derived at serve because the serve path
 * has only the stored bytes, not the origin response that produced them.
 *
 * ⚠ Like BLOBF_BREAKER_ONLY and BLOBF_ORIGIN_ENCODED, this bit is checked at
 * the serve chokepoint every hit path shares. It is NOT the anonymity
 * guarantee -- that comes from response_policy()'s unconditional
 * Authorization arm, which is what makes every stored blob anonymous in the
 * first place. This bit only adds the SS3.5 reuse permission on top.
 */
#define NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE  0x0010

/*
 * P4-3: every header pair in this blob has ALREADY passed
 * ngx_http_cache_turbo_header_admissible() -- this worker wrote the blob on
 * its own store path (filters.c body_filter_blob_write), where the identical
 * gate runs on the way IN. When the bit is set, restore_response_headers()
 * may skip the per-header re-validation (tchar name scan + CR/LF/NUL value
 * scan + the 18-entry header_skip walk, ~20 strncasecmp per header) instead
 * of paying it again on every L1 hit for bytes we produced and vetted.
 *
 * ⚠ THIS BIT IS A SECURITY GATE'S OFF SWITCH. It says "the AUD-HDR1 gate has
 * already run", and the ONLY thing that makes that claim true is that the
 * bytes never left this process's own trust domain. The blob written on the
 * store path is handed to BOTH l1->store() and backend->set()
 * (filters.c:1775), so a stamped blob DOES travel out to Redis/memcached and
 * can come back -- possibly from a compromised, MITM'd or simply
 * other-tenant L2 writer (AUD-TLS1). Honouring the bit off the wire would
 * hand an L2 writer a one-bit response-splitting / smuggling / Set-Cookie
 * primitive: set 0x0020, put "X: a\r\nSet-Cookie: sid=1" in the blob, and
 * restore replays it verbatim.
 *
 * Therefore the bit is CLEARED at every L2 ingress point, on the private
 * r->pool copy, before any consumer sees it:
 *   - redis.c     ngx_http_cache_turbo_redis_get_finish()
 *   - memcached.c ngx_http_cache_turbo_mc_get_finish()
 * (both at their `ctx->l2_blob = copy;` assignment)
 * Those two assignments are the ONLY producers of ctx->l2_blob, and every
 * downstream L2 consumer (the L1 promotion via store_if(), the breaker
 * snapshot, the SIE snapshot, the vary-marker consume, and serve() itself)
 * reads that same buffer -- so clearing there covers all of them by
 * construction rather than by enumeration. Use
 * ngx_http_cache_turbo_blob_clear_vetted() (blob.c); do not open-code it.
 *
 * Anything that adds a THIRD way for foreign bytes to become a blob this
 * process serves MUST clear the bit at that ingress too. Grep for
 * BLOBF_HDRS_VETTED before adding one.
 *
 * Bit choice: 0x0020. 0x0001 = BLOBF_BREAKER_ONLY, 0x0002 =
 * BLOBF_ORIGIN_ENCODED, 0x000C = the 2-bit ae-class, 0x0010 =
 * BLOBF_AUTH_SHAREABLE (P3-4), 0x0040 = BLOBF_HEAD_DERIVED (P5-6).
 * 0x0080 is BLOBF_POLICY_KNOWN (matching-304 freshness).
 *
 * Fail-safe direction: an OLD blob (or any blob whose bit is 0) simply gets
 * the full gate, which is today's behaviour. The bit can only ever REMOVE
 * work, never add trust that was not there, so a missing bit costs CPU and a
 * spurious one is what the clearing above exists to make impossible.
 */
#define NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED  0x0020

/*
 * P5-6: this blob was produced by a HEAD-triggered internal warm subrequest,
 * not by a client GET -- the origin was asked for the representation because a
 * HEAD arrived for a URL nothing had ever GET'd. cache_turbo_store_head is
 * what opts a location in; with the directive off (the default) no blob is
 * ever stamped and nothing below changes behaviour.
 *
 * ⚠⚠ THIS BIT IS THE ENTIRE SAFETY ARGUMENT FOR cache_turbo_store_head, and
 * it is enforced NEGATIVELY: a stamped blob may answer a HEAD and MUST NEVER
 * answer a GET. The subrequest is a real GET at the origin, so the stored
 * bytes are a genuine full representation -- but the request that CAUSED the
 * fetch was a HEAD, and a HEAD-only URL is by construction one nothing has
 * validated as a GET-serveable body in this deployment. Serving it to a GET
 * would publish a body no client on this path ever asked the origin for, on a
 * URL an operator only ever saw HEAD traffic against.
 *
 * Enforced at the SAME chokepoint as BLOBF_BREAKER_ONLY / BLOBF_AUTH_SHAREABLE
 * / BLOBF_ORIGIN_ENCODED -- ngx_http_cache_turbo_serve() -- and for the same
 * reason: the serve call sites are numerous (L1 hit, L2 fill, SWR stale, SIE,
 * cold wait, the breaker fallback) and a per-site check fails open the day the
 * next one is added. Fail CLOSED: a stamped blob reaching serve() on a
 * non-HEAD request is refused with NGX_DECLINED and the caller proceeds to the
 * origin exactly as on a miss, so the worst case is the pre-feature behaviour.
 *
 * ⚠ A GET that misses because of this guard OVERWRITES the head-derived entry
 * with an ordinary (unstamped) one on its own store, so the guard costs at
 * most one extra origin fetch per URL over the entry's lifetime -- it does not
 * pin a URL into permanent misses.
 *
 * The bit travels to L2 like every other flag bit and is honoured off the wire
 * on the way back. That is SAFE in the direction that matters: an L2 writer
 * can only ever make an entry LESS serveable by setting it (the opposite
 * direction from BLOBF_HDRS_VETTED, which is a gate's off-switch and is
 * therefore stripped at L2 ingress). Clearing it would be the dangerous
 * mutation, and no code clears it.
 *
 * Bit choice: 0x0040 -- the next free bit after BLOBF_HDRS_VETTED (0x0020);
 * 0x0001, 0x0002, 0x000C, 0x0010 and 0x0020 are taken. 0x0080 is
 * BLOBF_POLICY_KNOWN, 0x0100 and 0x0200 describe `place`.
 *
 * Fail-safe direction: a blob whose bit is 0 (every blob written before this
 * feature, and every blob written with the directive off) gets exactly
 * today's behaviour -- serveable to GET and HEAD alike. The bit can only ever
 * REMOVE reachability, never add it.
 */
#define NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED  0x0040

/* With HDRS_VETTED, proves the original freshness policy survived header
 * capture. Targeted TTLs and ignored fields cannot be recovered from CTB5. */
#define NGX_HTTP_CACHE_TURBO_BLOBF_POLICY_KNOWN  0x0080

/* The page was made after an internal redirect, a jump to a named location or
 * a rewrite. Compared together with `place`: the same location reached
 * directly is another place. */
#define NGX_HTTP_CACHE_TURBO_BLOBF_REDIRECTED  0x0100

/* With REDIRECTED: a backend had already answered this request before the
 * redirect (error_page with proxy_intercept_errors). Not compared. */
#define NGX_HTTP_CACHE_TURBO_BLOBF_AFTER_BACKEND  0x0200

/* The origin response passed the compression policy before its headers
 * were reduced for storage. Old entries have no positive eligibility. */
#define NGX_HTTP_CACHE_TURBO_BLOBF_COMPRESSIBLE  0x0400

/* The governing policy requires revalidation once freshness expires. */
#define NGX_HTTP_CACHE_TURBO_BLOBF_FRESH_ONLY  0x0800

/* The bit that keeps a page with these flags from this request, or 0.
 * `breaker`: the page would be the breaker's fallback. serve() enforces this;
 * the lookups and the claims ask first, so that a page the request cannot have
 * counts as absent. Reads no request memory: it may run under the zone mutex.
 * An ORIGIN_ENCODED page needs reader->classes (reader_classes()); without it
 * the page is refused. */
static ngx_inline ngx_uint_t
ngx_http_cache_turbo_entry_refused(ngx_uint_t flags,
    const ngx_http_cache_turbo_reader_t *reader, ngx_uint_t breaker)
{
    ngx_uint_t  class;

    if ((flags & NGX_HTTP_CACHE_TURBO_BLOBF_BREAKER_ONLY) && !breaker) {
        return NGX_HTTP_CACHE_TURBO_BLOBF_BREAKER_ONLY;
    }

    if (reader->auth && !(flags & NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE)) {
        return NGX_HTTP_CACHE_TURBO_BLOBF_AUTH_SHAREABLE;
    }

    if ((flags & NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED) && !reader->head) {
        return NGX_HTTP_CACHE_TURBO_BLOBF_HEAD_DERIVED;
    }

    if (flags & NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED) {
        class = (flags & NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_MASK)
                >> NGX_HTTP_CACHE_TURBO_BLOBF_AE_CLASS_SHIFT;

        if (class == NGX_HTTP_CACHE_TURBO_AE_CLASS_IDENTITY
            || !(reader->classes & (1u << class)))
        {
            return NGX_HTTP_CACHE_TURBO_BLOBF_ORIGIN_ENCODED;
        }
    }

    return 0;
}

/* Start a reader from the request; the codings are filled on demand. */
static ngx_inline void
ngx_http_cache_turbo_reader_set(ngx_http_request_t *r,
    ngx_http_cache_turbo_reader_t *reader)
{
    reader->auth = r->headers_in.authorization != NULL;
    reader->head = (r->method & NGX_HTTP_HEAD) != 0;
    reader->classes_known = 0;
    reader->classes = 0;
}

/*
 * S231-PERF-HDRWALK: one parsed TLV header entry, as produced by the single
 * walk inside ngx_http_cache_turbo_blob_validate() and consumed directly by
 * ngx_http_cache_turbo_restore_response() -- no second bounds-checking pass
 * over the same bytes. name/val point INTO the caller's blob buffer (same
 * lifetime as the blob itself; no copy).
 */
typedef struct {
    const u_char             *name;
    uint32_t                  nlen;
    const u_char              *val;
    uint32_t                   vlen;
    /* CTB5 / PERF-AUD2-03: the stored NGX_HTTP_CACHE_TURBO_HROLE_* tag for
     * this entry, already range-checked by blob_validate(). */
    uint32_t                  role;
} ngx_http_cache_turbo_blob_href_t;

/* ---- blob.c: helpers whose signature needs the two structs just above ----
 * module.c calls all three: blob_hdr_write() from body-filter/variant sites,
 * blob_validate() from the purge, access-L1-bounds, serve, SIE-arm and
 * body-filter sites. */
void ngx_http_cache_turbo_blob_hdr_write(u_char *dst,
    const ngx_http_cache_turbo_blob_hdr_t *h);
/* P4-3: strip NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED from a blob that came
 * from L2. MUST be called on the private copy at every L2 ingress point
 * before any consumer reads it -- see the bit's definition above for why this
 * is the whole security argument. Safe on a buffer too short to hold the wire
 * header (no-op) and on a blob that never had the bit. */
void ngx_http_cache_turbo_blob_clear_vetted(u_char *blob, size_t len);
/* Was this page made at another place than the one described by place and
 * flags (BLOBF_REDIRECTED)? True for a page without a place, and for a buffer
 * too short to hold the header. */
ngx_uint_t ngx_http_cache_turbo_blob_elsewhere(const u_char *blob, size_t len,
    const u_char *place, ngx_uint_t flags);
/* Are these two places known and the same? */
ngx_uint_t ngx_http_cache_turbo_place_same(const u_char *a, const u_char *b);
/* Write the digest of (base, kind, n, name) to id. base is the place this one
 * is in, NULL for a server. When base is not known, or the digest fails, id
 * becomes zeros and matches nobody. id and base may be the same buffer. */
void ngx_http_cache_turbo_place_digest(u_char *id, const u_char *base,
    u_char kind, ngx_uint_t n, const ngx_str_t *name);
/* refs_buf/refs_buf_cap (PERF-AUD2-06): an optional caller-owned array to
 * record decoded header refs into instead of pool-allocating one. Used when
 * refs_out != NULL and out->nheaders <= refs_buf_cap; refs_buf may be NULL
 * (or the cap 0) to always fall back to the pool path exactly as before. */
ngx_int_t ngx_http_cache_turbo_blob_validate(const u_char *blob, size_t len,
    ngx_http_cache_turbo_blob_hdr_t *out, const u_char **hdr_block,
    const u_char **body, ngx_pool_t *pool,
    ngx_http_cache_turbo_blob_href_t **refs_out,
    ngx_http_cache_turbo_blob_href_t *refs_buf, ngx_uint_t refs_buf_cap);


/* CTB6: fixed-endian versioned wire format. CTB5 (PERF-AUD2-02 + PERF-AUD2-03)
 * added the u8 date_len + 29-byte rendered Date after sie_ttl and a one-byte
 * role tag in front of every TLV header entry; CTB6 adds the 16-byte place and
 * 2 reserved bytes (92-byte header).
 * Old CTB1..CTB5 blobs in L2 fail the magic/version check and are treated as a
 * miss (cache self-heals), so no migration is needed — the keyspace turns over
 * once on upgrade.
 *
 * ⚠ Because the version bump makes an old blob a MISS, there is no "the field
 * is absent" state to fall back from: every blob that reaches a consumer has
 * already been proven to carry BOTH new fields. Do not add a formatting
 * fallback for the Date or a name-compare fallback for the role tag — neither
 * arm is reachable, and an unreachable arm is untestable dead weight.
 *
 * NOTE: the magic/version are bumped ONLY for an actual wire-LAYOUT change. A
 * purely semantic shift in already-laid-out bytes (e.g. the 2bcb914 switch from
 * storing a compressed body to an identity one) does NOT bump it — a reload
 * clears L1 shm and short TTLs age out any L2 copy, so a global keyspace
 * turnover would be unwarranted churn for a not-yet-in-production module. */
#define NGX_HTTP_CACHE_TURBO_BLOB_MAGIC    0x43544236
#define NGX_HTTP_CACHE_TURBO_BLOB_VERSION  6
/* Fixed wire size of the blob header (NOT sizeof the struct — that carries
 * native padding). All blob offsets derive from this constant. */
#define NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE 92
/* Offset of `place`; its size is NGX_HTTP_CACHE_TURBO_PLACE_LEN. */
#define NGX_HTTP_CACHE_TURBO_BLOB_PLACE_OFF 74

/* An ordinary L2 publication has an opaque identity after the declared
 * body. The object layout and marker layout are unchanged. Legacy objects
 * have no identity, and a matching suffix inside a body is never a version. */
#define NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC "CTV1"
#define NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN 20

#define NGX_HTTP_CACHE_TURBO_L2_STORE_PENDING  1
#define NGX_HTTP_CACHE_TURBO_L2_STORE_UNKNOWN  2

void ngx_http_cache_turbo_blob_publication_done(
    ngx_http_cache_turbo_zone_t *z, u_char *key, const ngx_str_t *version,
    ngx_int_t rc);

static ngx_inline const u_char *
ngx_http_cache_turbo_publication(const u_char *blob, size_t len)
{
    const u_char  *version;
    size_t         remaining, headers, body;

    if (len < NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE
              + NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN)
    {
        return NULL;
    }

    remaining = len - NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE
                    - NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN;
    headers = ngx_http_cache_turbo_get_u32(blob + 16);
    body = ngx_http_cache_turbo_get_u32(blob + 20);
    version = blob + len - NGX_HTTP_CACHE_TURBO_PUBLICATION_LEN;

    if (headers > remaining || body != remaining - headers
        || ngx_memcmp(version, NGX_HTTP_CACHE_TURBO_PUBLICATION_MAGIC, 4) != 0)
    {
        return NULL;
    }

    return version;
}

/*
 * GET-WRONG-KEY: L2 key-binding envelope. Every value the module stores in
 * Redis or memcached is "CTK1" + the 32-byte object digest the L2 key was
 * derived from, followed by the unchanged CTB5 blob. The GET path compares
 * that digest against the one its own request asked for before a single blob
 * byte is trusted.
 *
 * Why: a cleanly framed reply proves only that the peer spoke the protocol,
 * not that the bytes belong to the requested key. A confused or out-of-step
 * L2 (a desynced keepalive connection, a copied or renamed key, a misrouted
 * reply) could answer with a valid CTB5 blob stored for a DIFFERENT URL and
 * have it served -- and promoted to L1 -- as this one. The CTB5 header carries
 * no key, so nothing downstream could tell.
 *
 * Limit: the digest is not a secret; anyone who can write to the L2 can
 * compute it from the key, so this does not defend against a hostile writer.
 * That would need a keyed/authenticated binding.
 *
 * A value that fails the envelope (short, wrong magic, other digest) takes the
 * existing invalid-blob path: L2 answered, no blob is used. Old bare-CTB5
 * values therefore read as a miss after upgrade -- a one-time keyspace
 * turnover, exactly like a CTB version bump; no migration is needed.
 */
#define NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC      "CTK1"
#define NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN  4
#define NGX_HTTP_CACHE_TURBO_L2ENV_LEN        36  /* MAGIC_LEN + 32 */

/* Write the envelope for key_hash at p; returns the first byte after it. The
 * caller sizes the buffer as NGX_HTTP_CACHE_TURBO_L2ENV_LEN + blob length. */
static ngx_inline u_char *
ngx_http_cache_turbo_l2env_write(u_char *p, const u_char *key_hash)
{
    p = ngx_cpymem(p, NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC,
                   NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN);
    return ngx_cpymem(p, key_hash, 32);
}

/* Verify and strip the envelope in place. NGX_OK advances *value and *len
 * to the CTB5 bytes; anything else leaves them untouched. The length is
 * checked before any byte is read, and an envelope with no payload is
 * rejected. */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_l2env_strip(const u_char *key_hash, u_char **value,
    size_t *len)
{
    u_char  *p;

    if (*len <= NGX_HTTP_CACHE_TURBO_L2ENV_LEN) {
        return NGX_DECLINED;
    }

    p = *value;

    if (ngx_memcmp(p, NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC,
                   NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN) != 0
        || ngx_memcmp(p + NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN, key_hash, 32)
           != 0)
    {
        return NGX_DECLINED;
    }

    *value = p + NGX_HTTP_CACHE_TURBO_L2ENV_LEN;
    *len -= NGX_HTTP_CACHE_TURBO_L2ENV_LEN;

    return NGX_OK;
}

/*
 * CTB5 / PERF-AUD2-03: per-TLV-entry header ROLE tag.
 *
 * The store path already knows which of the three specially-handled response
 * headers each pair is -- Content-Type gets its own emit slot, and ETag /
 * Last-Modified are recognisable at capture time. Recording that as one byte
 * lets restore_response_headers() replace up to three
 * length+folded-first-byte-guarded ngx_strncasecmp per stored header per hit
 * with a single switch on an integer already loaded by the header walk.
 *
 * ⚠ The tag is a HINT, never an authority. The entry still carries its name
 * bytes verbatim and restore still emits them; a wrong-but-in-range tag from a
 * hostile L2 writer can only make restore file a header it already holds into
 * the wrong slot (e.g. treat an "X-Foo" pair as the ETag for the conditional
 * -request comparison). It cannot conjure a header, change a name, or bypass
 * ngx_http_cache_turbo_header_admissible(), which runs on the name/value bytes
 * regardless of the tag. An OUT-OF-RANGE tag is rejected outright by
 * blob_validate() -- a blob carrying one was not written by this module.
 *
 * Values are a dense 0..3 enum so the validator's bound is a single compare
 * and the restore switch compiles to a jump table.
 */
#define NGX_HTTP_CACHE_TURBO_HROLE_OTHER          0
#define NGX_HTTP_CACHE_TURBO_HROLE_CONTENT_TYPE   1
#define NGX_HTTP_CACHE_TURBO_HROLE_ETAG           2
#define NGX_HTTP_CACHE_TURBO_HROLE_LAST_MODIFIED  3
#define NGX_HTTP_CACHE_TURBO_HROLE_MAX            3

/* CTB5 / PERF-AUD2-02: fixed width of the rendered RFC-1123 Date field, and
 * its wire offsets inside the blob header. 29 = strlen("Mon, 28 Sep 1970
 * 06:00:00 GMT"), which is what ngx_http_time() always produces. */
#define NGX_HTTP_CACHE_TURBO_BLOB_DATE_LEN  29
#define NGX_HTTP_CACHE_TURBO_BLOB_DATE_OFF  45

/* P4-5: slice size for the zero-copy body chain built by
 * ngx_http_cache_turbo_serve(). All bufs point into the SAME refcounted blob,
 * so this is purely how finely the body is presented to the output filters --
 * it costs one ngx_buf_t + one ngx_chain_t per 32 KB of body and no data copy.
 * 32 KB is nginx's own conventional output-buffer size; see the long comment
 * at the construction site for why `output_buffers` itself is not reachable
 * here and why the buf count stays bounded. */
#define NGX_HTTP_CACHE_TURBO_SERVE_CHUNK  32768

/* Bounds on the blob's `created` field (AUD-BLOB-CREATED). It is stored as a
 * signed int64 wire field but is always written as `(int64_t) ngx_time()` at
 * store time (module.c) — a real store timestamp. Every consumer computes age
 * as `now - created` (time_t, i.e. plain signed subtraction) with NO overflow
 * check before it, e.g. `ngx_time() - (time_t) bh.created`; the `age < 0`
 * clamps downstream run only AFTER that subtraction has already happened.
 * A blob is not a trusted store artifact once it crosses L2 (Redis/memcached):
 * an attacker with L2 write access, or a corrupted/bit-flipped entry, can set
 * `created` to any int64, including INT64_MIN — `now - INT64_MIN` is signed
 * overflow, i.e. undefined behaviour, before any clamp gets a chance to run.
 * Reject rather than clamp, same as status/stale_ttl above: a `created` this
 * far from "a real store timestamp" was not written by this module. The floor
 * is 0 (this module's blob format did not exist before the Unix epoch); the
 * ceiling is FOREVER_TTL past "now" at validation time, generous enough to
 * absorb clock skew between nodes while still rejecting a blob claiming to
 * have been stored decades in the future. */
#define NGX_HTTP_CACHE_TURBO_BLOB_CREATED_MIN  ((int64_t) 0)

/* LOCK_POLL_MS (module.c only) */
/* Cold-miss wait-loop poll interval (ms): a loser re-checks L1/L2 this often
 * until the winner fills the entry or cache_turbo_lock_timeout elapses (v10). */
#define NGX_HTTP_CACHE_TURBO_LOCK_POLL_MS  100

/* memcached_ka_bucket_s/item_t/ka_t + MAX_BUCKETS + extern (memcached.c only) */
/* Memcached keepalive pool per-profile bucket (v14). Peer addr is the only
 * profile identity (no auth/TLS/db like redis). */
typedef struct ngx_http_cache_turbo_memcached_ka_bucket_s
    ngx_http_cache_turbo_memcached_ka_bucket_t;

typedef struct {
    ngx_queue_t                                     queue;
    ngx_connection_t                               *connection;
    ngx_http_cache_turbo_memcached_ka_bucket_t    *bucket;
} ngx_http_cache_turbo_memcached_ka_item_t;

struct ngx_http_cache_turbo_memcached_ka_bucket_s {
    ngx_uint_t   inited;
    ngx_uint_t   max;
    ngx_uint_t   count;
    ngx_msec_t   timeout;
    ngx_queue_t  cache;
    ngx_queue_t  free;
    ngx_http_cache_turbo_memcached_ka_item_t *items;
    socklen_t    socklen;
    ngx_sockaddr_t sockaddr;
};

#define NGX_HTTP_CACHE_TURBO_MEMCACHED_KA_MAX_BUCKETS  16

typedef struct {
    ngx_uint_t  nbuckets;
    ngx_http_cache_turbo_memcached_ka_bucket_t
                buckets[NGX_HTTP_CACHE_TURBO_MEMCACHED_KA_MAX_BUCKETS];
} ngx_http_cache_turbo_memcached_ka_t;

extern ngx_http_cache_turbo_memcached_ka_t ngx_http_cache_turbo_memcached_ka;


/* L2 backend failure reason (redis.c and memcached.c). An op carries one in
 * op->reason (0 = no failure seen) and its l2_account helper turns it into
 * exactly one increment of the matching vhost_backend_t counter of the slot
 * copied into the op at issue. Reasons are tagged at the drivers' existing
 * terminal branch points, never from reply text: a timer expiry is TIMEOUT,
 * a failure before the first reply byte of a fresh connect is CONNECT, an
 * AUTH/SELECT `-` reply or any TLS handshake/verify failure is AUTH_TLS, a
 * framing/size violation is PROTOCOL, a skip inside the connect-backoff
 * window is BACKOFF, and the rest (a framed error reply, a local allocation
 * or event failure, a peer close after the first byte) is OTHER. The values
 * fit a 3-bit op field; mirrored by the unit and fuzz shims. */
enum {
    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE = 0,
    NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
    NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS,
    NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF,
    NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
};

/* First-wins: the earliest, most specific classification of a failure stands
 * (a timer expiry beats the CONNECT that the same no-reply teardown would
 * derive, and every later generic fallback is a no-op). */
#define ngx_http_cache_turbo_l2_reason(op, why)                               \
    do {                                                                      \
        if ((op)->reason == 0) {                                              \
            (op)->reason = (why) & 7u;                                        \
        }                                                                     \
    } while (0)


/* ---- vary.c (Vary/variant/Accept-Encoding classification group) ----
 *
 * module.c's access/header/body-filter phases (above this group's old
 * position in the file) call the auto-Vary prepare/apply pair and the
 * variant/marker digest helpers; ngx_http_cache_turbo_normalized_args_variable
 * (kept in module.c, in the $cache_turbo_normalized_args variable
 * registration block) calls the query-arg denylist and Vary-suffix helpers.
 * ngx_http_cache_turbo_vary_prepare loses the `ngx_inline` it had while
 * single-TU -- a cross-TU call cannot stay inline. */

ngx_int_t ngx_http_cache_turbo_vary_prepare(ngx_http_cache_turbo_ctx_t *ctx)
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;


/* PERF-AUD2-01: deferred form of vary_prepare(). The prologue used to call
 * vary_prepare() unconditionally whenever clcf->auto_vary was on (the shipped
 * default), spending a full SHA-256 on EVERY request; a fresh L1 hit returns
 * NGX_DONE from access_l1_serve_fresh() without reaching a single reader of
 * ctx->vary_marker_key, so that digest was computed and discarded.
 *
 * The fix is deferral, NOT gating: gating the prepare on the zone's `markers`
 * counter would leave vary_marker_key zeroed on a cold node and silently
 * defeat the cross-node L2 marker fallback (see the C3 comment in
 * access_prologue()). Instead every reader calls this first, and it computes
 * the key at most once per prologue pass. The reachability set of the digest
 * is therefore a strict subset of the old one, and the BYTES it produces are
 * identical -- marker_hash() is a pure function of ctx->cache_key, which the
 * prologue has already built before any reader runs.
 *
 * ctx->vary_marker_key_ready is cleared at the top of every access_prologue()
 * pass, right after build_key() may have rewritten cache_key, so a
 * park/resume re-entry recomputes exactly as the old code did. */
static ngx_inline ngx_int_t NGX_HTTP_CACHE_TURBO_MUST_CHECK
ngx_http_cache_turbo_vary_prepare_lazy(ngx_http_cache_turbo_ctx_t *ctx)
{
    if (!ctx->vary_marker_key_ready) {
        if (ngx_http_cache_turbo_vary_prepare(ctx) != NGX_OK) {
            return NGX_ERROR;
        }
        ctx->vary_marker_key_ready = 1;
    }

    return NGX_OK;
}

ngx_int_t ngx_http_cache_turbo_vary_apply(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_ctx_t *ctx, uint32_t *hash)
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_vary_local_gen(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z,
    ngx_http_cache_turbo_ctx_t *ctx) NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_variant_hash(ngx_http_request_t *r,
    ngx_str_t *base, ngx_int_t bits, ngx_uint_t gen, u_char out[32])
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_marker_hash(ngx_str_t *base, u_char out[32])
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;
/* Publish a fixed-size marker blob without lowering its L2 generation. */
ngx_int_t ngx_http_cache_turbo_memcached_set_marker(
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash, u_char *blob,
    time_t retain_ttl) NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_marker_store_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z, u_char marker_key[32], ngx_int_t bits,
    ngx_uint_t gen, time_t ttl, time_t retain_ttl, ngx_uint_t guard)
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_marker_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_zone_t *z, ngx_str_t *base, ngx_int_t bits,
    ngx_uint_t gen, time_t ttl, time_t retain_ttl)
    NGX_HTTP_CACHE_TURBO_MUST_CHECK;
ngx_int_t ngx_http_cache_turbo_variant_index_name(ngx_str_t *base, u_char *buf,
    size_t *len) NGX_HTTP_CACHE_TURBO_MUST_CHECK;
void ngx_http_cache_turbo_classify_vary(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers,
    ngx_uint_t response_encoded, ngx_int_t *bits_out, ngx_uint_t *nocache_out,
    ngx_uint_t *unsafe_axis_out);
ngx_uint_t ngx_http_cache_turbo_response_encoded(ngx_http_request_t *r);
ngx_uint_t ngx_http_cache_turbo_response_ae_class(ngx_http_request_t *r);
ngx_uint_t ngx_http_cache_turbo_ae_class_accepted(ngx_http_request_t *r,
    ngx_uint_t class);
void ngx_http_cache_turbo_reader_classes(ngx_http_request_t *r,
    ngx_http_cache_turbo_reader_t *reader);

/* One "name=value" part of the argument string, pointing into it; nlen is the
 * length of the name and equals len when there is no '='. */
typedef struct {
    u_char  *data;
    size_t   len;
    size_t   nlen;
} ngx_http_cache_turbo_tok_t;

/* Called from ngx_http_cache_turbo_normalized_args_variable() in module.c. */
size_t ngx_http_cache_turbo_vary_suffix(ngx_http_request_t *r,
    ngx_int_t vary, u_char *buf);
ngx_int_t ngx_http_cache_turbo_var_set(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, u_char *src, size_t len);
ngx_int_t ngx_http_cache_turbo_tok_denied(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_tok_t *tok);
void ngx_http_cache_turbo_tok_sort(ngx_http_cache_turbo_tok_t *toks,
    ngx_uint_t n);
/* R3-3: build clcf->strip_bitmap[]/strip_bitmap_all from the combined
 * built-in + normalize_strip denylist. Config-time only; called once from
 * ngx_http_cache_turbo_merge_normalize() after normalize_strip is final. */
void ngx_http_cache_turbo_build_strip_bitmap(ngx_http_cache_turbo_loc_conf_t *clcf);

/* ---- match.c (cookie / query-arg / URI matching group, MAINT-SPLIT) ----
 *
 * Split out of module.c together with the FUZZ-EXTRACT auto-classify block it
 * lives in. Only the symbols module.c still calls across the TU boundary lose
 * `static`; every other helper in that group stays file-local. None of them
 * carried `ngx_inline`, so no qualifier had to be dropped for the cross-TU
 * call. */

ngx_int_t ngx_http_cache_turbo_name_same(u_char *a, u_char *ae, u_char *b,
    u_char *be);
ngx_int_t ngx_http_cache_turbo_auto_skip(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf);
char *ngx_http_cache_turbo_compile_auto_presets(ngx_conf_t *cf,
    ngx_http_cache_turbo_loc_conf_t *clcf);
ngx_int_t ngx_http_cache_turbo_auto_header_present(ngx_http_request_t *r,
    ngx_array_t *names);
ngx_uint_t ngx_http_cache_turbo_hdr_name_eq(u_char *a, u_char *b, size_t n);
ngx_int_t ngx_http_cache_turbo_ascii_caseeq(const u_char *a, const u_char *b,
    size_t len);
ngx_int_t ngx_http_cache_turbo_req_header_named(ngx_http_request_t *r,
    u_char *name, size_t len);
ngx_int_t ngx_http_cache_turbo_cookie_lookup(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_str_t *name,
    ngx_http_cache_turbo_cookie_cursor_t *cur, ngx_str_t *name_out,
    ngx_str_t *val_out);
ngx_int_t ngx_http_cache_turbo_bypass_uri_match(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf);
ngx_uint_t ngx_http_cache_turbo_bypass_stale_uri_match(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf);

/* Shared with the hex-decode helpers that stayed in module.c — the reason the
 * comment above its definition gives for hexval living inside the FUZZ region. */
ngx_int_t ngx_http_cache_turbo_hexval(u_char c);

/* ---- module.c helpers the filters.c group calls across the TU boundary ----
 *
 * MAINT-SPLIT step E moved the header/body filters out of module.c; these
 * twenty helpers stayed behind (their other callers are in module.c) and lose
 * `static` so the moved filters can still reach them. Definitions are
 * unchanged apart from the dropped qualifier, and none carried `ngx_inline`.
 *
 * ⚠ breaker_is_origin_failure and breaker_should_record live inside module.c's
 * UNIT-EXTRACT breaker-failure block, so ci/tests/unit/generated_shm.inc now
 * carries them without `static` too -- the same shape breaker_should_consult
 * already had inside that block before this split. */
ngx_uint_t ngx_http_cache_turbo_breaker_from_origin(ngx_uint_t upstream,
    ngx_uint_t native_cached);
ngx_uint_t ngx_http_cache_turbo_breaker_is_origin_failure(ngx_uint_t status);
ngx_uint_t ngx_http_cache_turbo_breaker_should_record(ngx_uint_t served,
    ngx_uint_t from_origin, ngx_uint_t is_main, ngx_uint_t threshold);
/* Make a rendered key text safe to frame (0x1f); see module.c. build_key() and
 * the admin ?key= purge must both use it, or their digests differ. */
ngx_int_t ngx_http_cache_turbo_key_escape(ngx_pool_t *pool, ngx_str_t *key);
/* Is this the page shown after a refusal? build_key() then extends the key. */
ngx_uint_t ngx_http_cache_turbo_refused(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_build_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx);
void ngx_http_cache_turbo_emit_surrogate_key(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf);
ngx_int_t ngx_http_cache_turbo_header_admissible(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *name, size_t nlen, u_char *val, size_t vlen);

/* Directive setters + the ngx_http_cache_turbo(...) top-level directive, now
 * defined in ngx_http_cache_turbo_conf.c (MAINT-SPLIT step H). Non-static:
 * ngx_http_cache_turbo_commands[] in module.c references each as a function
 * pointer. */
char *ngx_http_cache_turbo_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_backend(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_cache_control(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_key(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_valid_conf(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_max_size_conf(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_admin(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_tag(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_require_header(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_stale_mult(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_beta(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_lock_timeout(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_min_uses(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_breaker_open_conf(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_scan_resistant(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_l2_negative_ttl(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_min_uses_window(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_lock_ttl_conf(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_vary_marker_revalidate(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_keep_stale(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_warm_max(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_warm_dir(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_warm_sitemap(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_warm_interval(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_warm_rate(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
/* Lexical confinement of a path relative to cache_turbo_warm_dir (admin.c),
 * shared by ?url_file= and the cache_turbo_warm_sitemap path form. NULL when
 * acceptable, else the reason. */
const char *ngx_http_cache_turbo_warm_file_rel_check(const u_char *p,
    size_t len);
char *ngx_http_cache_turbo_use_stale(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_preset(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_normalize_strip(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_normalize_vary(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_vary_ignore(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_backend_prefix(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_bypass_uri(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_cache_turbo_bypass_stale_uri(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_key_cookie_conf(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
char *ngx_http_cache_turbo_ignore_set_cookie_conf(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);

/*
 * P5-8: is C a legal RFC 6265 cookie-name byte?
 *
 * cookie-name is an RFC 9110 token: any VCHAR except the separators. Written as
 * ONE table rather than duplicated inline chains, because the config-time
 * validator and the runtime Set-Cookie parser MUST agree exactly -- a byte the
 * validator accepts but the parser rejects makes a configured name silently
 * inert, and a byte the parser accepts but the validator rejects is a name the
 * operator can never configure. Two hand-maintained lists WILL drift; one table
 * cannot.
 *
 * Rejects CTLs and SP (c <= 0x20), DEL and everything above (c >= 0x7f), and
 * the separator set.
 */
static ngx_inline ngx_int_t
ngx_http_cache_turbo_is_cookie_name_byte(u_char c)
{
    static const char  seps[] = "=;,\"()<>@:\\/[]?{}\t";

    if (c <= 0x20 || c >= 0x7f) {
        return 0;
    }

    return ngx_strchr(seps, (int) c) == NULL;
}

/* Evaluate the response once and populate every cacheability decision field.
 * cacheable_reason names the first response-policy veto, or _NONE when none
 * fired; callers must provide out. */
void ngx_http_cache_turbo_response_policy(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_list_t *headers,
    ngx_http_cache_turbo_response_policy_t *out);
/* Release, once, the cross-node lock of a claim that will never write L2. */
void ngx_http_cache_turbo_l2_unlock_failed(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_ctx_t *ctx);
ngx_int_t ngx_http_cache_turbo_sie_rewrite(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx);
ngx_int_t ngx_http_cache_turbo_sie_snap_body_len(ngx_http_cache_turbo_ctx_t *ctx,
    size_t *body_lenp);
time_t ngx_http_cache_turbo_status_ttl(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_uint_t status);
ngx_int_t ngx_http_cache_turbo_test_arg_scan_header(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_test_armings_header(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_test_backoff_header(ngx_http_request_t *r);
/* COR-5(b): "drops=<n>,reissues=<n>" for the auto-Vary variant-index
 * self-heal. Compiles to a no-op returning NGX_OK outside a TEST_FAULTS
 * build; the counters themselves only exist in one. */
ngx_int_t ngx_http_cache_turbo_test_varidx_header(ngx_http_request_t *r);

ngx_int_t ngx_http_cache_turbo_test_cookie_scan_header(ngx_http_request_t *r);
ngx_uint_t ngx_http_cache_turbo_use_stale_triggers(ngx_uint_t mask,
    ngx_uint_t status, ngx_uint_t transport_failure);
ngx_uint_t ngx_http_cache_turbo_transport_failure(ngx_http_request_t *r);
ngx_uint_t ngx_http_cache_turbo_breaker_retry_failures(ngx_http_request_t *r);
/* With cache_turbo_breaker_count_retries on, record each failed earlier
 * upstream attempt in zone. Call it before the final outcome is recorded. */
void ngx_http_cache_turbo_breaker_record_retries(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *zone);
/* One breaker outcome per pass: watch when the pass gets its ctx, settle the
 * earlier passes when an internal redirect has started a new one. */
void ngx_http_cache_turbo_breaker_watch(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx, ngx_http_cache_turbo_loc_conf_t *clcf);
ngx_http_cache_turbo_zone_t *ngx_http_cache_turbo_breaker_settle_earlier(
    ngx_http_request_t *r);

/* ---- filters.c (response header/body filter group, MAINT-SPLIT step E) ----
 *
 * The request HOT PATH. Split out of module.c verbatim; the two next-filter
 * chain pointers moved with it because every call site is in that file, so
 * filters.c owns the chain hand-off end to end.
 *
 * Only four symbols cross the TU boundary. 304_renewable() is shared with the
 * background refresh in module.c. header_filter and body_filter lose
 * `static` because ngx_http_cache_turbo_filter_chain_init() installs them (and
 * module.c reaches them only through that call); chain_init itself is the new
 * seam module.c's ngx_http_cache_turbo_filter_init() calls in place of the two
 * save-and-install pairs it used to perform inline, at the same point and in
 * the same order. Every other helper in the group stays file-local static, and
 * none of them carried `ngx_inline`, so no qualifier had to be dropped and the
 * hot path gains no cross-TU call that was previously inlined. */
ngx_int_t ngx_http_cache_turbo_header_filter(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_body_filter(ngx_http_request_t *r,
    ngx_chain_t *in);
ngx_int_t ngx_http_cache_turbo_filter_chain_init(void);
ngx_http_cache_turbo_zone_t *ngx_http_cache_turbo_warm_defer_outcome(
    ngx_http_request_t *r);
ngx_uint_t ngx_http_cache_turbo_304_renewable(
    const ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t flags,
    ngx_uint_t tags_known);


/* ---- access.c (access/precontent request-handling group, MAINT-SPLIT step F) --
 *
 * The request HOT PATH and the module's main entry point. Split out of module.c
 * verbatim: the PURGE precontent handler, the access handler with its prologue
 * and eligibility gates, the L1 and L2 phases, the only-if-cached / breaker /
 * min-uses gates, the cold-miss single-flight machinery, and the blob-reference
 * pool cleanups.
 *
 * Three symbols leave access.c. The two phase handlers lose `static` because
 * ngx_http_cache_turbo_init() in module.c pushes their ADDRESS onto
 * cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers, unchanged and in the same
 * order as before the split -- nothing mutable crosses the boundary, so no
 * *_init() shim is warranted here (step E needed one only because it owned two
 * MUTABLE next-filter pointers). blob_cleanup leaves because
 * ngx_http_cache_turbo_serve(), which stays in module.c, registers it as a pool
 * cleanup handler; the record it fills is per-request pool memory, so this is a
 * shared type and a function address, never shared mutable module-scope state.
 *
 * Eleven module.c helpers lose `static` in the other direction, below.
 *
 * None of the six carried `ngx_inline`, and no function in the moved range did
 * either, so no inlining qualifier was dropped and the hot path gains no call
 * the compiler was previously required to inline. */
ngx_int_t ngx_http_cache_turbo_access_handler(ngx_http_request_t *r);
/* Runs between try_files and mirror. It acts only for a request that passed
 * over a page of another place and goes to a backend next: that request must
 * ask for the claim first. */
ngx_int_t ngx_http_cache_turbo_final_handler(ngx_http_request_t *r);

/* Give up cold-miss claims of earlier passes of this request. Returns how
 * many. Which ones: */
#define NGX_HTTP_CACHE_TURBO_CLAIMS_ALL    0
#define NGX_HTTP_CACHE_TURBO_CLAIMS_FINAL  1   /* taken by final_handler */
#define NGX_HTTP_CACHE_TURBO_CLAIMS_ASK    2   /* ctx->place_ask */
ngx_uint_t ngx_http_cache_turbo_claims_drop(ngx_http_request_t *r,
    ngx_uint_t which);
ngx_int_t ngx_http_cache_turbo_precontent_handler(ngx_http_request_t *r);

/* POST_READ: keeps the method name apart from the one error_page sets. */
ngx_int_t ngx_http_cache_turbo_method_handler(ngx_http_request_t *r);

/* CT-PARKED-REENTRY: r->write_event_handler while a phase handler has parked
 * the request (r->main->count++, NGX_AGAIN/NGX_DONE). The phase engine leaves
 * ngx_http_core_run_phases installed there, so any client write event during
 * the park (a keepalive connection whose earlier send blocked keeps EPOLLOUT
 * armed; a client byte or RST then fires it) would re-run the parking handler
 * and start a second op on the same request. Same idiom as limit_req's delay:
 * swap the handler at the park, restore ngx_http_core_run_phases right before
 * the resume calls it. The restore is conditional (unpark) so a terminate that
 * installed ngx_http_terminate_handler while parked is not clobbered. */
void ngx_http_cache_turbo_parked_handler(ngx_http_request_t *r);

static ngx_inline void
ngx_http_cache_turbo_unpark(ngx_http_request_t *r)
{
    if (r->write_event_handler == ngx_http_cache_turbo_parked_handler) {
        r->write_event_handler = ngx_http_core_run_phases;
    }
}

/* PERF-7 blob-reference cleanup record. Lives here rather than in access.c
 * because ngx_http_cache_turbo_serve() (module.c) allocates one as pool cleanup
 * data and writes both fields, while access.c owns the handler that reads and
 * releases them. */
typedef struct {
    ngx_http_cache_turbo_zone_t  *z;
    u_char                       *data;
} ngx_http_cache_turbo_blob_cln_t;

void ngx_http_cache_turbo_blob_cleanup(void *data);

/* ---- module.c helpers the access.c group calls across the TU boundary ----
 *
 * Each was `static` in module.c before MAINT-SPLIT step F and lost the
 * qualifier so the moved access/L1/L2/breaker paths can still reach it.
 * Definitions stay in ngx_http_cache_turbo_module.c.
 *
 * breaker_action stays inside module.c's UNIT-EXTRACT breaker-failure block
 * with the other four breaker predicates, which are already non-static there
 * and slice identically; ci/tests/unit/extract_shm.sh is unaffected. */
ngx_int_t ngx_http_cache_turbo_serve(ngx_http_request_t *r, u_char *copy,
    size_t len, ngx_uint_t stale, ngx_http_cache_turbo_zone_t *z,
    u_char *ref_data, ngx_uint_t xcache);
ngx_int_t ngx_http_cache_turbo_add_header(ngx_http_request_t *r, u_char *name,
    size_t nlen, u_char *val, size_t vlen);
ngx_uint_t ngx_http_cache_turbo_breaker_action(ngx_uint_t state,
    ngx_uint_t has_body);

/* Request Cache-Control interpretation and the autotune effective-value pair.
 * These sit above the moved range in module.c and are its remaining inbound
 * dependencies. Six of the eight now have access.c as their ONLY caller;
 * effective_beta is also used by module.c's refresh-dice path. purge_request
 * is the PURGE body that access.c's precontent handler dispatches to; it has
 * since moved to ngx_http_cache_turbo_purge.c (MAINT-SPLIT step G), so its
 * declaration below is now purge.c's inbound dependency on this header, not
 * module.c's.
 *
 * All eight are pure functions of their arguments over per-request ctx or the
 * zone's own state -- none of them touches module-scope mutable state, so
 * nothing shared crosses the TU boundary here beyond the call itself. */
ngx_int_t ngx_http_cache_turbo_effective_beta(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z);
ngx_int_t ngx_http_cache_turbo_effective_load(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_http_cache_turbo_zone_t *z);
typedef ngx_int_t (*ngx_http_cache_turbo_l2_del_reply_pt)(
    ngx_http_request_t *r, void *data, ngx_int_t rc);

ngx_int_t ngx_http_cache_turbo_l2_del_wait(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    ngx_http_cache_turbo_l2_del_reply_pt reply, void *data);
/* cross-site refusal of a state-changing request (admin.c) */
ngx_uint_t ngx_http_cache_turbo_cross_site(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_cross_site_refused(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_turbo_l2_del_error(ngx_http_request_t *r,
    ngx_int_t rc);
ngx_int_t ngx_http_cache_turbo_purge_request(ngx_http_request_t *r,
    ngx_http_cache_turbo_loc_conf_t *clcf);
void ngx_http_cache_turbo_req_serve_verdict(ngx_http_cache_turbo_ctx_t *ctx,
    time_t created, time_t now, time_t fresh_until,
    ngx_int_t *fresh_ok, ngx_int_t *stale_ok);
void ngx_http_cache_turbo_request_freshness_bounds(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx);
ngx_int_t ngx_http_cache_turbo_request_no_store(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx);
ngx_int_t ngx_http_cache_turbo_request_only_if_cached(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx);
ngx_int_t ngx_http_cache_turbo_request_revalidate(ngx_http_request_t *r,
    ngx_http_cache_turbo_ctx_t *ctx);


/* testkit probe integration, defined in ngx_http_cache_turbo_probe.c.
 *
 * Both are inside NGX_TEST_HARNESS because their definitions are: that whole
 * file compiles to nothing without the macro, so declaring them
 * unconditionally would let module.c reference symbols that do not exist in a
 * shipping build. The macro is defined only by nginx-module-testkit's
 * t/module/config, which ci/tools/testkit-stage.sh is the sole caller of. */
#ifdef NGX_TEST_HARNESS
char *ngx_http_cache_turbo_probe(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
void ngx_http_cache_turbo_probe_hooks_register(void);
void ngx_http_cache_turbo_probe_zone_reset(void);
#endif

#endif /* NGX_HTTP_CACHE_TURBO_INTERNAL_H_INCLUDED_ */
