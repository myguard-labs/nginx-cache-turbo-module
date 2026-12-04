/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_http_cache_turbo_probe.c -- nginx-module-testkit probe integration.
 *
 * WHAT THIS IS FOR
 *   testkit's prober grew a cross-process shared-memory invariant lens
 *   (`fanout` / `quiesce` / `zone_invariant`, testkit PR #220). That lens is
 *   the only oracle in this project's toolbox that can see the module's real
 *   race class: nginx workers are fork()ed processes sharing an mmap guarded
 *   by ngx_shmtx, which helgrind and TSan both structurally cannot model --
 *   they reason about pthread primitives inside ONE address space.
 *
 *   The lens needs one thing from a consumer: a shared counter it can read
 *   from several workers at once. testkit's own reference module has none, so
 *   all three `zone_invariant` forms are TAUTOLOGICALLY green there and its
 *   shm-coherence scenario deliberately asserts none of them. This file is the
 *   real home of that coverage: it renders this module's own zone counters
 *   into the probe document so ci/prober-scenarios/shm-coherence-varidx/ can
 *   assert on them and, when the counters are wrong, go red.
 *
 * WHY IT IS NOT A COMPILE-TIME DEPENDENCY OF THE SHIPPING MODULE
 *   The whole file is inside `#ifdef NGX_TEST_HARNESS`, and the #include of
 *   testkit's header is inside that guard too. In every build this repo ships
 *   -- packages, ci-build.sh, the runtime suite -- NGX_TEST_HARNESS is
 *   undefined, this translation unit compiles to nothing, and testkit's
 *   headers are never opened. The .so is byte-identical to one built without
 *   the file in the source list.
 *
 *   The macro is defined ONLY by testkit's t/module/config, which appends
 *   -DNGX_TEST_HARNESS to the global CFLAGS of the tree it is configured into.
 *   ci/tools/testkit-stage.sh is the sole caller that configures both modules
 *   into one tree, so "harness build" and "staged by testkit-stage.sh" are the
 *   same set of builds. No --with-cc-opt of our own is needed or wanted: a
 *   second way to turn the probe on is a second way to turn it on by accident.
 *
 *   The include path likewise costs nothing normally. `config` adds testkit's
 *   src/ to ngx_module_incs only when $TESTKIT_ROOT names a real checkout, so
 *   an ordinary build has no such -I and no such dependency.
 *
 * WHY THE DIRECTIVE IS OURS AND NOT test_ref_probe
 *   testkit's ref module points ngx_test_probe_json() at ITS OWN zone (NULL in
 *   every scenario but one). A probe aimed at a zone this module did not
 *   create renders "zone":{"present":false} and never reaches the zone_render
 *   dispatch at all -- the hook would be registered, linked, and never called
 *   once. So the probe location has to be served by a handler that passes OUR
 *   ngx_shm_zone_t, which means our own directive.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#ifdef NGX_TEST_HARNESS

#include "ngx_test_probe.h"

#include "ngx_http_cache_turbo_module.h"


static u_char *ngx_http_cache_turbo_probe_zone_render(u_char *buf,
    u_char *last, ngx_shm_zone_t *zone);
static ngx_int_t ngx_http_cache_turbo_probe_fault_set(ngx_shm_zone_t *zone,
    ngx_test_probe_fault_e fault, ngx_int_t nth);
static ngx_int_t ngx_http_cache_turbo_probe_handler(ngx_http_request_t *r);


/*
 * The zone the probe location was pointed at.
 *
 * A single file-scope pointer rather than a loc_conf member: the handler needs
 * it, the directive is the only writer, and it is set in the master before any
 * worker forks -- so every worker inherits the same value and nothing here
 * races. A loc_conf member would be the tidier shape in a shipping directive,
 * but this whole file exists only under NGX_TEST_HARNESS and adding a member
 * to ngx_http_cache_turbo_loc_conf_t would change that struct's layout between
 * a harness build and a shipping build. That is exactly the kind of
 * conditional ABI divergence that makes a harness build stop being a faithful
 * proxy for the real one.
 */
static ngx_shm_zone_t  *ngx_http_cache_turbo_probe_zone;


/*
 * FROZEN STRUCT, POSITIONAL INITIALISATION.
 *
 * ngx_test_probe_hooks_t is documented as frozen and its consumers initialise
 * it positionally; testkit's header states that appending a member there would
 * be a build failure in every downstream repo under -Wextra -Werror, which is
 * why the zone-independent hooks live in a SECOND struct instead. Following
 * the documented convention rather than designated initialisers keeps this
 * file in the same shape as the other consumers, so a future member addition
 * breaks here the same way it breaks there -- loudly, at compile time.
 *
 * The second member is fault_set. This module implements
 * NGX_TEST_PROBE_FAULT_SLAB in every harness build and
 * NGX_TEST_PROBE_FAULT_PALLOC only in a TEST_FAULTS one, and returns
 * NGX_DECLINED for every other value of the enum -- which is the same answer
 * the probe gives for a module with no fault hook at all, so
 * `fault_tempfile=`, `fault_accept=`, both codec sites and (without
 * TEST_FAULTS) `fault_palloc=` are refused rather than reported applied.
 */
static const ngx_test_probe_hooks_t  ngx_http_cache_turbo_probe_hooks = {
    ngx_http_cache_turbo_probe_zone_render,
    ngx_http_cache_turbo_probe_fault_set
};


void
ngx_http_cache_turbo_probe_hooks_register(void)
{
    ngx_test_probe_register(&ngx_http_cache_turbo_probe_hooks);
}


/*
 * Clear the zone pointer at the start of every config parse, so the
 * directive handler's duplicate guard (below) tests THIS parse rather than
 * the module's own registration from a previous one.
 *
 * WHY THIS IS THE RIGHT RESET POINT
 *   ngx_http_cache_turbo_probe_zone is process-lifetime storage, but nginx's
 *   config lifecycle is not process-lifetime: ngx_http_block() runs every
 *   NGX_HTTP_MODULE's preconfiguration hook, THEN calls ngx_conf_parse(),
 *   THEN runs postconfiguration -- for every parse, including a SIGHUP
 *   reload, which builds a brand-new cycle from scratch. A static cleared
 *   only once (e.g. at module load) or never at all stays set forever, so
 *   the SECOND parse's directive handler finds it already non-NULL and
 *   refuses with "is duplicate" -- rejecting every reload, not just a
 *   conf that actually names the directive twice.
 *
 *   Calling this from preconfiguration -- which runs before ngx_conf_parse
 *   on EVERY parse, the first one included -- means the guard in
 *   ngx_http_cache_turbo_probe() still sees NULL exactly once per parse and
 *   non-NULL on a genuine second `cache_turbo_probe` line in the same conf.
 *   That is the behaviour the duplicate guard exists for; only the "which
 *   parse" scope was wrong, not the guard itself.
 *
 * WHY THIS IS SAFE ACROSS A FAILED RELOAD
 *   A SIGHUP builds the new cycle inside ngx_init_cycle(), which runs this
 *   reset (via preconfiguration) against the NEW cycle's ngx_conf_t before
 *   anything else. If parsing or init then fails, ngx_init_cycle() returns
 *   NULL and the master reverts to running the OLD ngx_cycle_t unchanged --
 *   it never signals the old workers to exit or re-fork. Each running
 *   worker is a fork() of an ancestor master from the LAST SUCCESSFUL parse,
 *   so its own copy of this static (in its own address space) was set
 *   correctly then and was never touched by the failed attempt: the reset
 *   above only ever runs in whichever process is currently executing
 *   ngx_init_cycle(), and a failed reload's version of that process is
 *   discarded, never forked from. The request-time reader
 *   (ngx_http_cache_turbo_probe_handler()) therefore always sees a valid
 *   pointer to the zone actually backing its own process's config -- old
 *   zone in workers that kept running an old config, new zone in workers
 *   started after a successful reload -- never a dangling one.
 *
 *   The master process's own copy is left cleared (or pointing at a
 *   half-parsed new cycle) after a failed attempt, but the master never
 *   serves probe requests, and the next reload attempt clears it again via
 *   this same hook before its directive handler runs.
 */
void
ngx_http_cache_turbo_probe_zone_reset(void)
{
    ngx_http_cache_turbo_probe_zone = NULL;
}


/* Registry observation only: no registration, counter writes or config changes.
 * The production mutex protects the published table across master/worker
 * processes. Hex labels preserve exact bytes without a second JSON escaper. */
static u_char *
ngx_http_cache_turbo_probe_registry(u_char *buf, u_char *last,
    ngx_shm_zone_t *zone, ngx_http_cache_turbo_zone_t *z)
{
    ngx_http_cache_turbo_shctx_t *sh;
    ngx_http_cache_turbo_vhost_slot_t *slot;
    ngx_uint_t i;
    uintptr_t start, end, address, label;

    sh = ngx_http_cache_turbo_zone_sh(z);
    start = (uintptr_t) zone->shm.addr;
    end = start + zone->shm.size;
    ngx_shmtx_lock(ngx_http_cache_turbo_zone_mutex(z));
    buf = ngx_slprintf(buf, last,
                      ",\"registry\":{\"capacity\":%ui,\"count\":%ui"
                      ",\"drops\":%uA,\"used_bytes\":%uA"
                      ",\"table\":\"%p\",\"slots\":[",
                      sh->vhost_capacity, sh->vhost_count,
                      ngx_atomic_fetch_add(&sh->vhost_registry_drops, 0),
                      (ngx_atomic_uint_t) sh->used_bytes, sh->vhost_slots);
    for (i = 0; i < sh->vhost_count; i++) {
        slot = sh->vhost_slots[i];
        address = (uintptr_t) slot;
        label = (uintptr_t) slot->identity.data;
        buf = ngx_slprintf(buf, last,
                          "%s{\"pointer\":\"%p\",\"shared\":%ui,\"label\":\"",
                          i ? "," : "", slot,
                          (ngx_uint_t) (address >= start && address < end
                          && sizeof(*slot) <= end - address
                          && label >= start && label <= end
                          && slot->identity.len <= end - label));
        if ((size_t) (last - buf) >= slot->identity.len * 2) {
            buf = ngx_hex_dump(buf, slot->identity.data, slot->identity.len);
        }
        buf = ngx_slprintf(buf, last, "\",\"hits\":%uA,\"misses\":%uA}",
                          ngx_atomic_fetch_add(&slot->hits, 0),
                          ngx_atomic_fetch_add(&slot->misses, 0));
    }
    ngx_shmtx_unlock(ngx_http_cache_turbo_zone_mutex(z));
    return ngx_slprintf(buf, last, "]}");
}


/* Probe buffer bounds; see the sizing note on the handler. */
#define CT_PROBE_LIT(s)     (sizeof(s) - 1)
#define CT_PROBE_PTR_MAX    (2 + 2 * sizeof(void *))     /* "%p": 0x + hex */
#define CT_PROBE_SLOT_MAX                                                    \
    (CT_PROBE_LIT(",{\"pointer\":\"") + CT_PROBE_PTR_MAX                      \
     + CT_PROBE_LIT("\",\"shared\":") + NGX_INT_T_LEN                       \
     + CT_PROBE_LIT(",\"label\":\"") + 2 * 255                              \
     + CT_PROBE_LIT("\",\"hits\":") + NGX_ATOMIC_T_LEN                      \
     + CT_PROBE_LIT(",\"misses\":") + NGX_ATOMIC_T_LEN + CT_PROBE_LIT("}"))
#define CT_PROBE_HEAD_MAX                                                    \
    (CT_PROBE_LIT(",\"registry\":{\"capacity\":") + NGX_INT_T_LEN            \
     + CT_PROBE_LIT(",\"count\":") + NGX_INT_T_LEN                           \
     + CT_PROBE_LIT(",\"drops\":") + NGX_ATOMIC_T_LEN                        \
     + CT_PROBE_LIT(",\"used_bytes\":") + NGX_ATOMIC_T_LEN                   \
     + CT_PROBE_LIT(",\"table\":\"") + CT_PROBE_PTR_MAX                      \
     + CT_PROBE_LIT("\",\"slots\":[") + CT_PROBE_LIT("]}"))
/* Hook scalars (varidx_inflight, hits, misses, lookups, ct_digest) and the
 * handler's binding/cycle_pool/arm_applied members and closing brace. */
#define CT_PROBE_TAIL_MAX                                                    \
    (5 * (NGX_INT_T_LEN + 24) + 2 * (CT_PROBE_PTR_MAX + 24)                  \
     + NGX_INT_T_LEN + 24 + 1)


/* Upper bound of the registry text for a zone: zero when the registry is not
 * rendered (no initialised zone), else head plus capacity widest rows. */
static size_t
ngx_http_cache_turbo_probe_registry_bound(ngx_shm_zone_t *zone)
{
    ngx_http_cache_turbo_zone_t *z;

    z = zone->data;
    if (z == NULL || z->nstripes == 0 || ngx_http_cache_turbo_zone_sh(z) == NULL) {
        return 0;
    }
    return CT_PROBE_HEAD_MAX
           + ngx_http_cache_turbo_zone_sh(z)->vhost_capacity * CT_PROBE_SLOT_MAX;
}


/*
 * Append this module's shared counters to the probe's "zone" object.
 *
 * CONTRACT (ngx_test_probe_hooks_t): the generic members are already rendered
 * and the object is still open, so this leads with a comma, does NOT close the
 * brace, renders only through ngx_slprintf against `last`, and returns the new
 * `last`. Called WITHOUT the slab mutex held -- the hook owns its own locking.
 *
 * SCALAR AND REGISTRY SNAPSHOTS
 *   Each scalar below is an ngx_atomic_t read through
 *   ngx_atomic_fetch_add(&f, 0), which is the module's own established
 *   spelling for "atomic load" (purge.c:169, module.c:1973, admin.c:332). Not
 *   one of them is part of a multi-word invariant that a reader must see
 *   atomically as a group, so there is nothing for the zone mutex to protect
 *   that the atomics do not already. Taking it would be worse than useless: it
 *   would serialise the probe against the very request traffic the fanout is
 *   trying to observe, and the counters would then be sampled at moments the
 *   lens itself created. The appended registry snapshot takes its production
 *   mutex because its published table/count form a multi-word invariant.
 *
 * WHICH FIELDS, AND WHICH INVARIANT FORM EACH ONE FEEDS
 *
 *   varidx_inflight -- the `at_rest` oracle, and the reason this file exists.
 *     Incremented in redis_tag_add_many() immediately before a varidx op is
 *     launched (redis.c:1706) and decremented in redis_op_done(), which every
 *     completion and every failure path funnels through (redis.c:1715, :3515).
 *     Its resting value is therefore 0, and a strand -- a launch whose
 *     completion never decremented -- leaves it above 0 forever. That is
 *     COR-5's defect class (PR #443), which until now had no automated guard
 *     at all. Paired with a `quiesce` in the rule so the reading is taken
 *     after the counter stopped moving rather than at an arbitrary instant.
 *
 *   hits / misses / lookups -- the `monotonic` oracle.
 *     varidx_inflight is deliberately NOT the monotonic field: it goes both up
 *     and down by design, so asserting it never decreases would be asserting a
 *     falsehood and the form would fire on correct behaviour. A monotonic
 *     oracle needs a field that is genuinely non-decreasing, and `lookups` is
 *     one by construction: hits and misses are lifetime tallies, only ever
 *     ngx_atomic_fetch_add(+1) (access.c:301,320,380,403,461,928,2443,2855,
 *     2908,2953,3054,3088,3107,3143), zeroed exactly once when a fresh zone is
 *     carved (shm.c:172-173) and never reset thereafter -- a reload inherits
 *     the live shm rather than re-initialising it. The sum is rendered as its
 *     own field rather than left for the rule to add, because `zone_invariant`
 *     takes ONE field path and cannot compute over two.
 *
 *   ct_digest -- the `coherent` oracle.
 *     The generic zone.digest already exists, but it is derived from SLAB
 *     bookkeeping and so proves coherence of nginx's allocator, not of this
 *     module's own counters. A worker whose view of the module's shared
 *     struct had diverged -- a per-worker copy that drifted, a write that
 *     never reached the shared page -- would still agree with its siblings on
 *     zone.digest while disagreeing about every field above. Folding the
 *     module fields into one value makes that disagreement one rule line wide,
 *     which is the same argument testkit's header makes for zone.digest
 *     itself.
 *
 *     Mixed with small odd multipliers so that a compensating pair of errors
 *     (one counter high by k, another low by k) still moves the digest.
 *     Truncated to 31 bits so it renders as a non-negative %i and stays clear
 *     of the probe's own negative-reading refusal, which treats a negative
 *     value as an unavailable sentinel rather than a datum.
 */
static u_char *
ngx_http_cache_turbo_probe_zone_render(u_char *buf, u_char *last,
    ngx_shm_zone_t *zone)
{
    ngx_uint_t                     inflight, hits, misses, lookups, digest;
    ngx_http_cache_turbo_zone_t   *z;

    /*
     * The probe reaches present:true off shm.addr alone, so it can call this
     * for a zone whose init() has not run -- and after a failed init, z->sh is
     * NULL while shm.addr is not. Rendering nothing is the honest answer: the
     * rule's fields are then absent from the document and the prober reports
     * an unavailable reading, which is a FAILURE in every form. Substituting
     * zeros here would satisfy `at_rest == 0` on a zone that never
     * initialised.
     */
    if (zone == NULL || zone->data == NULL) {
        return buf;
    }

    z = zone->data;

    if (z->nstripes == 0 || ngx_http_cache_turbo_zone_sh(z) == NULL) {
        return buf;
    }

    inflight = (ngx_uint_t) ngx_atomic_fetch_add(
                   &ngx_http_cache_turbo_zone_sh(z)->varidx_inflight, 0);
    hits     = (ngx_uint_t) ngx_atomic_fetch_add(
                   &ngx_http_cache_turbo_zone_sh(z)->hits, 0);
    misses   = (ngx_uint_t) ngx_atomic_fetch_add(
                   &ngx_http_cache_turbo_zone_sh(z)->misses, 0);

    lookups = hits + misses;

    digest = (inflight * 31 + hits * 131 + misses * 8191 + lookups * 65521)
             & 0x7fffffff;

    buf = ngx_slprintf(buf, last,
                        ",\"varidx_inflight\":%ui"
                        ",\"hits\":%ui"
                        ",\"misses\":%ui"
                        ",\"lookups\":%ui"
                        ",\"ct_digest\":%ui",
                        inflight, hits, misses, lookups, digest);
    return ngx_http_cache_turbo_probe_registry(buf, last, zone, z);
}


/*
 * Arm or disarm this module's ONE probe-addressable fault site.
 *
 * CONTRACT (ngx_test_probe_hooks_t.fault_set): the probe has already parsed
 * and validated the query argument, decided which site it named and bounded
 * the digit run, so everything arriving here is well-formed. All this hook
 * does is store the result for a site it actually has, and refuse everything
 * else. NGX_OK means applied; NGX_DECLINED means "no such fault site here" --
 * deliberately the SAME answer as a module that registered no hook at all, so
 * a rule naming an unimplemented site is refused rather than reported armed.
 *
 * WHY ONLY FAULT_SLAB.
 *   It is the only site this module has a single honest chokepoint for in
 *   every build that can host the probe.
 *   ngx_http_cache_turbo_shm_alloc_evict() is the SOLE allocation funnel for
 *   cached payload and metadata -- every node allocation, and via blob_alloc()
 *   every body allocation, passes through it, and it is one of only two
 *   ngx_slab_alloc* call sites in the whole module (the other carves the shctx
 *   once at zone init, before any request exists). One gate there covers the
 *   entire class.
 *
 *   FAULT_TEMPFILE and FAULT_ACCEPT name machinery this module does not own
 *   at all, and the two codec sites belong to compression filters.
 *   Registering them would mean claiming an arm the module cannot honour -- a
 *   query answered "applied" that injects nothing, which is strictly worse
 *   than a refusal because it reads as coverage.
 *
 *   FAULT_PALLOC (`fault_palloc=N`) is the second site, and only in a
 *   TEST_FAULTS build. There the allocation funnel
 *   (ngx_http_cache_turbo_testalloc.h) sends every module ngx_palloc-family
 *   call through one gate, and its fault_alloc countdown fails exactly the
 *   Nth call once (end of module.c). This hook routes FAULT_PALLOC to that
 *   countdown, the same one the module-local `cache_turbo_test_fault_alloc`
 *   location arms. A harness build without TEST_FAULTS has no funnel, so the
 *   route is compiled out there and the hook declines FAULT_PALLOC like any
 *   other site it has no fault point for.
 *
 *   The PALLOC arm differs from FAULT_SLAB in three ways:
 *     - it is PROCESS-LOCAL: the countdown is a static in the worker that
 *       served the probe request, not a zone field, so it arms that worker
 *       only. A prober test must run one worker (the probe test does).
 *     - it is DEFERRED: N counts from the next request, not from inside the
 *       probe request. This hook has no request to hang that on, so it only
 *       parks the value and the probe handler commits it to its own pool
 *       (probe_set/probe_commit, end of module.c, say why).
 *     - N is 1-based and N <= 0 disarms at once, matching the module-local
 *       `?n=` arm; fault_slab's nth is a 0-based countdown.
 *   It is checked before the zone checks below on purpose: a process-local
 *   arm does not depend on the zone being ready, so a not-ready zone must not
 *   refuse it. The probe only calls this hook with a non-NULL zone
 *   (ngx_test_probe_arm), which this module always supplies.
 *
 * THE STORE IS NOT UNDER THE ZONE MUTEX, ON PURPOSE.
 *   Same reasoning as zone_render above: this runs on a probe request, and
 *   taking the shpool mutex here would serialise the probe against the very
 *   request traffic the arm is about to be measured against. The trip side, in
 *   shm_alloc_evict(), DOES hold that mutex (it is the same critical section
 *   as the allocation), so the countdown is only ever decremented under it.
 *   The one unsynchronised operation is this single word-sized store, which is
 *   why the field is ngx_atomic_t rather than a plain ngx_uint_t.
 *
 *   The store is also idempotent in the direction that matters: an arm that
 *   lands while another worker is mid-decrement either wins or loses the race
 *   for that one attempt, and either way the field ends holding a valid
 *   countdown or the disarmed sentinel. There is no torn intermediate state to
 *   observe, because there is no multi-word invariant here.
 */
static ngx_int_t
ngx_http_cache_turbo_probe_fault_set(ngx_shm_zone_t *zone,
    ngx_test_probe_fault_e fault, ngx_int_t nth)
{
    ngx_http_cache_turbo_zone_t  *z;

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (fault == NGX_TEST_PROBE_FAULT_PALLOC) {
        return ngx_http_cache_turbo_test_fault_alloc_probe_set(nth);
    }
#endif

    if (fault != NGX_TEST_PROBE_FAULT_SLAB) {
        return NGX_DECLINED;
    }

    /*
     * "Zone not ready" is an explicit NGX_DECLINED in the contract, and the
     * checks are the same three zone_render makes: the probe reaches this hook
     * off shm.addr alone, so it can be called for a zone whose init() never
     * ran, and after a FAILED init z->sh is NULL while shm.addr is not.
     * Storing into that would be a NULL dereference; reporting NGX_OK without
     * storing would be worse -- the rule would believe it armed a fault that
     * can never fire.
     */
    if (zone == NULL || zone->data == NULL) {
        return NGX_DECLINED;
    }

    z = zone->data;

    if (z->nstripes == 0 || ngx_http_cache_turbo_zone_sh(z) == NULL) {
        return NGX_DECLINED;
    }

    /*
     * A negative nth is the documented DISARM. Restoring the sentinel rather
     * than storing the negative value is what keeps the encoding closed: the
     * field is unsigned, so a stored -1 and the sentinel are the same word,
     * but -2 would land as a colossal countdown that never trips and never
     * clears.
     */
    if (nth < 0) {
        ngx_http_cache_turbo_zone_sh(z)->fault_slab_countdown =
            NGX_HTTP_CACHE_TURBO_FAULT_DISARMED;
        return NGX_OK;
    }

    ngx_http_cache_turbo_zone_sh(z)->fault_slab_countdown =
        (ngx_atomic_uint_t) nth;

    return NGX_OK;
}


/*
 * `cache_turbo_probe <zone>;` -- location level, harness builds only.
 *
 * Binds the probe location to a cache_turbo zone and installs the handler.
 * The zone is looked up with ngx_shared_memory_add() exactly as
 * `cache_turbo <zone>;` does, so naming a zone no cache_turbo_zone declared is
 * caught by nginx's own "zone was not defined" at the end of configuration
 * rather than by a NULL deref here.
 */
char *
ngx_http_cache_turbo_probe(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t                 *value;
    ngx_shm_zone_t            *shm_zone;
    ngx_http_core_loc_conf_t  *core_lcf;

    value = cf->args->elts;

    if (ngx_http_cache_turbo_probe_zone != NULL) {
        return "is duplicate";
    }

    shm_zone = ngx_shared_memory_add(cf, &value[1], 0,
                                     &ngx_http_cache_turbo_module);
    if (shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_http_cache_turbo_probe_zone = shm_zone;

    core_lcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    core_lcf->handler = ngx_http_cache_turbo_probe_handler;

    return NGX_CONF_OK;
}


/*
 * The directive handler, reached from the ONE entry appended to
 * ngx_http_cache_turbo_commands[] in module.c under the same NGX_TEST_HARNESS
 * guard. It is a member of the module's own command array rather than a
 * second array of its own because nginx binds exactly one ngx_command_t[] per
 * ngx_module_t; a separate array here would compile, link, and never be read.
 */
/*
 * Content handler: render the probe snapshot as JSON.
 *
 * Buffer sizing: NGX_TEST_PROBE_JSON_MAX covers the generic document; the zone
 * name is rendered escaped (up to 6x raw, \u00XX being the longest expansion).
 * Registry space is the configured slot capacity (immutable, validated <= 1024
 * at init) times the widest slot row (255-byte hex label, widest counters and
 * pointers) plus the registry header; the writers render at most vhost_count
 * <= vhost_capacity rows. CT_PROBE_TAIL_MAX covers the hook scalars and the
 * handler's own trailing members. Undersizing truncates the JSON --
 * ngx_slprintf stops at `last` -- which surfaces as a parse error on EVERY
 * case rather than a wrong assertion on one.
 */
static ngx_int_t
ngx_http_cache_turbo_probe_handler(ngx_http_request_t *r)
{
    u_char       *buf, *last;
    size_t        len, size;
    ngx_int_t     rc;
    ngx_buf_t    *b;
    ngx_uint_t    arm_applied;
    ngx_chain_t   out;
    ngx_http_cache_turbo_loc_conf_t *lcf;
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    u_char        fa[4 * (sizeof(",\"fa_fired_at\":") + NGX_INT_T_LEN)];
    u_char       *fa_last;
#endif

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    /*
     * Discard the body before answering. An unread body stays in the
     * connection buffer and the next request on a keepalive connection parses
     * it as its request line.
     */
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    /*
     * S24: process any fault-injection arm in the query string BEFORE
     * rendering, so the document reflects the state after arming -- the order
     * testkit's PROBE_HTTP_TEMPLATE.c documents and its ref module follows.
     *
     * ⚠ THIS CALL IS WHAT MAKES fault_set REACHABLE AT ALL. Registering the
     * hook is not enough: ngx_test_probe_json() never consults it, and
     * ngx_test_probe_arm() is called by the CONSUMER's probe handler, never by
     * the renderer. A handler that registers the hook and omits this line
     * compiles, links, loads, answers every probe read correctly, and declines
     * every fault_slab= query while looking fully instrumented.
     *
     * The return value is not an error for the probe document. NGX_DECLINED
     * here means "no arm in this query" as well as "refused", and a plain read
     * is the ordinary case for every other oracle, so it must not become a
     * 500 that takes every other reading down with it. It is rendered instead,
     * as "arm_applied" (1 for NGX_OK, else 0), so a prober can see a refused
     * arm directly as well as by the fault never firing.
     *
     * In a TEST_FAULTS build the fault_alloc countdown report ("fa_left",
     * "fa_calls", "fa_fired", "fa_fired_at") is snapshotted FIRST, before the
     * arm and before this handler allocates, so like the module-local
     * location's report it shows the state before this request's argument is
     * applied. Read a live countdown with `fault_palloc=-1`: the disarm lands
     * before this request allocates, so the read cannot count or fire. A
     * fault_palloc arm is then committed to this request's pool, which makes
     * it go live only after this request is freed (end of module.c).
     */
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    fa_last = ngx_http_cache_turbo_test_fault_alloc_probe_render(fa,
                  fa + sizeof(fa));
#endif

    arm_applied = (ngx_test_probe_arm(ngx_http_cache_turbo_probe_zone,
                                      &r->args)
                   == NGX_OK);

#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    if (ngx_http_cache_turbo_test_fault_alloc_probe_commit(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
#endif

    size = NGX_TEST_PROBE_JSON_MAX + CT_PROBE_TAIL_MAX;
    if (ngx_http_cache_turbo_probe_zone != NULL) {
        size += ngx_http_cache_turbo_probe_zone->shm.name.len * 6 + 64;
        size += ngx_http_cache_turbo_probe_registry_bound(
                    ngx_http_cache_turbo_probe_zone);
    }
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    size += (size_t) (fa_last - fa);
#endif

    /* Render straight into the response buffer: no second copy on GET. */
    b = ngx_create_temp_buf(r->pool, size);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    buf = b->pos;

    last = ngx_test_probe_json(buf, buf + size,
                               ngx_http_cache_turbo_probe_zone);
    if (last == buf || last[-1] != '}') {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    lcf = ngx_http_get_module_loc_conf(r, ngx_http_cache_turbo_module);
    last = ngx_slprintf(last - 1, buf + size,
                       ",\"binding\":\"%p\",\"cycle_pool\":\"%p\""
                       ",\"arm_applied\":%ui",
                       lcf->vhost_binding ? lcf->vhost_binding->slot : NULL,
                       ngx_cycle->pool, arm_applied);
#if defined(NGX_HTTP_CACHE_TURBO_TEST_FAULTS) \
    && NGX_HTTP_CACHE_TURBO_TEST_FAULTS
    last = ngx_slprintf(last, buf + size, "%*s",
                        (size_t) (fa_last - fa), fa);
#endif
    last = ngx_slprintf(last, buf + size, "}");
    len = (size_t) (last - buf);

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = (off_t) len;

    ngx_str_set(&r->headers_out.content_type, "application/json");
    r->headers_out.content_type_lowcase = NULL;

    if (r->method == NGX_HTTP_HEAD) {
        return ngx_http_send_header(r);
    }

    b->last = last;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}

#endif /* NGX_TEST_HARNESS */
