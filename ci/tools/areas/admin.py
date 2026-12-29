"""cache-turbo runtime tests — admin area.

Split out of ci/tools/test_runtime.py (MAINT-T1). Tests live here; the fixtures,
Origin/Nginx harness and helpers stay in test_runtime_base. test_runtime
star-imports this module, so every test stays reachable as
``test_runtime.<name>`` (run_named.py) and as a bare name inside run_all()
(lint-orphan-tests.py).
"""

from __future__ import annotations

import collections
import collections.abc
import contextlib
import json
import pathlib
import shutil
import socket
import struct
import time

# Underscore-prefixed names are NOT re-exported by `import *`, so the
# private helpers this module actually calls are imported explicitly.
from abort_fixture import (
    H2_FLAG_END_HEADERS,
    H2_FLAG_END_STREAM,
    H2_HEADERS,
    H2_METHOD,
    DelayProxy,
    H2Client,
    _h2_frame,
    _hpack_literal,
    http2_style,
)
from stats_crawler_cases import crawler_exposition, crawler_values
from test_runtime_base import *
from test_runtime_base import (
    _admin_lock_waits,
    _admin_min_uses_skips,
    _admin_stat,
    _config_test_result,
    _errlog_level,
    _errlog_window_start,
    _redis_conns_received,
)


def test_min_uses_lock_merged_concurrent_claim(ng: Nginx, origin: Origin) -> None:
    """S231-PERF-MISSLOCKS: count_miss() + claim() now run under ONE zone-mutex
    hold (clcf->l1->resolve_miss()) instead of two back-to-back acquisitions on
    the min_uses>1 && cache_turbo_lock-on cold path. This pins the merged
    behaviour, including the concurrent case the two-lock version had to
    handle across its (now closed) gap between the two acquisitions: a second
    worker claiming the key in between.

    /mmulock/ (private zone mmulockz) sets min_uses 3 with cache_turbo_lock on
    (its default). Prime the key to 2/3 -- one below the threshold that flips
    count_miss() from NGX_DECLINED to NGX_OK -- then fire a CONCURRENT burst.
    Every burst request's count_miss() sees the SAME already-2 counter and
    crosses to 3 (min_uses counts every miss on a body-less node, not just the
    winner's), so all of them proceed into claim() on this pass. Exactly one
    must become the CLAIM_WINNER regenerator; the rest must take CLAIM_LOSER
    (or, once the winner's store lands, CLAIM_FRESH) and wait rather than each
    independently reaching the origin -- collapsing the burst to the SAME
    small number of origin fetches test_cold_single_flight requires, proving
    the merge did not reopen the single-flight window between the counting
    decision and the claim decision. A regression that ran claim() against a
    STALE pre-merge lookup (the seam resolve_miss()'s contract comment calls
    out: re-resolving ctn after count_miss_locked() may have just inserted a
    counter node) would let a second burst request also see the key "absent"
    and allocate a SECOND stub, breaking single-flight — this test's origin
    fetch bound catches that the same way test_cold_single_flight's bound
    catches the classic v10 stampede."""
    uri = f"/mmulock/mmu-{time.time()}"          # never fetched before
    base = origin.hits_for("/mmu-")
    skips0 = _admin_min_uses_skips(ng, "/_cache_mmulock")
    waits0 = _admin_lock_waits(ng, "/_cache_mmulock")

    # Prime to 2/3, serially, so the fixture starts from a known counter state
    # (mirrors test_min_uses's own priming) before the concurrent burst below
    # exercises the merged resolve_miss() at the exact miss that crosses the
    # threshold and enters claim() for the first time.
    for i in (1, 2):
        s, _, h = fetch(ng.port, uri)
        assert s == 200, f"priming req{i} status {s}"
        assert "x-cache" not in h, f"priming req{i} must not be a HIT: {h}"
    assert origin.hits_for("/mmu-") == base + 2, "both priming misses must reach origin"
    assert _admin_min_uses_skips(ng, "/_cache_mmulock") - skips0 == 2, \
        "priming misses must both be counted as min_uses skips"

    # Rendezvous burst on the threshold-crossing request, same discipline as
    # test_cold_single_flight: unsynchronised starts let a straggler arrive
    # after the winner's fill and take CLAIM_FRESH without ever parking,
    # driving lock_waits to 0 while single-flight still worked correctly.
    readers = 24
    barrier = threading.Barrier(readers)

    def _burst_reader(_i: int) -> tuple[int, str, dict]:
        barrier.wait()
        return fetch(ng.port, uri)

    with concurrent.futures.ThreadPoolExecutor(max_workers=readers) as pool:
        results = list(pool.map(_burst_reader, range(readers)))
    assert {r[0] for r in results} == {200}, \
        f"threshold-crossing burst returned {set(r[0] for r in results)}"

    # All readers must agree on one body: exactly one regenerated copy, not
    # one per request (which is what a reopened window between count_miss()
    # and claim() would produce -- see test_cold_lock_off_stampedes for the
    # contrast when single-flight is genuinely off).
    bodies = {r[1] for r in results}
    assert len(bodies) == 1, \
        f"threshold-crossing burst served {len(bodies)} distinct bodies " \
        f"(single-flight window reopened between count_miss and claim)"

    regens = origin.hits_for("/mmu-") - base - 2   # minus the 2 priming misses
    assert regens <= 3, \
        f"merged min_uses+lock single-flight failed: {regens} origin fetches " \
        f"for {readers} concurrent threshold-crossing readers"

    # The collapse must have happened via the wait path, not just lucky
    # timing -- same liveness proof test_cold_single_flight requires.
    assert _admin_lock_waits(ng, "/_cache_mmulock") - waits0 > 0, \
        "no requests waited on the merged claim -- single-flight did not engage"

    # No further min_uses skip: the threshold was already crossed by the first
    # burst request's count_miss(), so every subsequent one in the burst takes
    # the NGX_OK arm (proceeds into claim()), never the NGX_DECLINED short-
    # circuit resolve_miss() also has to reproduce.
    assert _admin_min_uses_skips(ng, "/_cache_mmulock") - skips0 == 2, \
        "the burst must not add any further min_uses skip past the threshold"
    drain_origin(origin)


def test_min_uses(ng: Nginx, origin: Origin) -> None:
    """v15 cache_turbo_min_uses N: a response is cached only after its key has
    cold-missed N times. /minuses/ sets N=3 — the first two misses run to the
    origin without storing, the third stores, the fourth is a HIT served from
    cache. The min_uses_skips counter rises by exactly the two skipped misses."""
    uri = "/minuses/page1"                       # never fetched before
    base = origin.hits_for("/page1")
    skips0 = _admin_min_uses_skips(ng)

    # Below threshold: misses 1 and 2 both reach the origin, neither is cached.
    for i in (1, 2):
        s, _, h = fetch(ng.port, uri)
        assert s == 200, f"sub-threshold req{i} status {s}"
        assert "x-cache" not in h, \
            f"req{i} must NOT be a HIT (below min_uses): {h.get('x-cache')}"
    assert origin.hits_for("/page1") == base + 2, \
        f"both sub-threshold reqs must hit origin: {origin.hits_for('/page1') - base}"

    # The third miss reaches the threshold: THIS request stores (still served
    # from the origin, no X-Cache), so its body is what later HITs return.
    s, b3, h3 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h3, \
        "the threshold-reaching miss is served from origin, then stored"
    assert origin.hits_for("/page1") == base + 3, "the storing miss must reach the origin"

    # The fourth request is now a cache HIT — no further origin traffic.
    s, b4, h4 = fetch(ng.port, uri)
    assert h4.get("x-cache") == "HIT", f"req4 X-Cache={h4.get('x-cache')}"
    assert origin.hits_for("/page1") == base + 3, "req4 must be served from cache, not origin"
    assert b4 == b3, "the HIT body must match the response that was stored"

    # Exactly the two sub-threshold misses were skipped (origin, no store).
    assert _admin_min_uses_skips(ng) - skips0 == 2, \
        f"min_uses_skips delta {_admin_min_uses_skips(ng) - skips0} != 2"


def test_min_uses_status_is_miss(ng: Nginx, origin: Origin) -> None:
    """HG-MINUSES-STATUS-EXPIRED: $cache_turbo_status is MISS on every
    below-threshold min_uses miss. The documented contract is EXPIRED = a
    cached entry found past its serveable window, MISS = no serveable entry;
    a body-less min_uses COUNTER node is not a cached entry, so the 2nd
    sub-threshold miss (which finds the counter the 1st created) must not read
    EXPIRED. Covers both the plain /minuses/ path and the lock-on merged
    resolve_miss() path (/mmulock/). The threshold-reaching (storing) miss is
    MISS too; the next request is the HIT. serve_reason stays '-' throughout.
    A genuinely expired object keeps reading EXPIRED (test_status_expired)."""
    for prefix in ("/minuses/", "/mmulock/"):
        uri = f"{prefix}st-{time.time()}"
        legs = []
        for _ in range(4):
            s, _, h = fetch(ng.port, uri)
            assert s == 200, f"{prefix} status {s}"
            legs.append(h.get("x-ct-status"))
        assert legs == ["MISS", "MISS", "MISS", "HIT"], \
            f"{prefix} X-CT-Status per leg {legs}"
    drain_origin(origin)


def test_min_uses_off_by_default(ng: Nginx) -> None:
    """A location with no cache_turbo_min_uses stores on the first miss (the
    feature is off by default) — proving min_uses doesn't change the baseline."""
    s, _, h1 = fetch(ng.port, "/c/minuses-default")    # /c/ has no min_uses
    assert s == 200 and "x-cache" not in h1, "first miss must reach origin"
    s, _, h2 = fetch(ng.port, "/c/minuses-default")
    assert h2.get("x-cache") == "HIT", \
        f"second req must HIT (min_uses default 1): {h2.get('x-cache')}"


def test_min_uses_band_aggressive(ng: Nginx, origin: Origin) -> None:
    """H3c: the AGGRESSIVE band raises min_uses to 2, with NO directive present.

    This is the band column doing the work: /pab/ carries only
    `cache_turbo_preset aggressive`, so the gate can only be armed by the band's
    min_uses=2. The first miss must therefore go to the origin WITHOUT storing,
    and the second must also reach the origin (it is the one that stores), so
    the third is the first HIT.

    Contrast with min_uses=1, where request 2 would already be a HIT -- that
    single difference is what distinguishes 'the band value reached the runtime'
    from 'some caching happened'. Paired with test_min_uses_band_balanced_is_1,
    which runs the identical sequence against the default preset and DOES get a
    HIT on request 2; if the column were wired to every band, that test fails."""
    uri = "/pab/band-minuses"                    # never fetched before
    base = origin.hits
    skips0 = _admin_min_uses_skips(ng)

    # Request 1: below the band threshold -> origin, not stored.
    s, _, h1 = fetch(ng.port, uri)
    assert s == 200, f"req1 status {s}"
    assert "x-cache" not in h1, \
        f"req1 must not be a HIT: {h1.get('x-cache')}"

    # Request 2: reaches min_uses=2 -> served from origin, and THIS one stores.
    s, b2, h2 = fetch(ng.port, uri)
    assert s == 200, f"req2 status {s}"
    assert "x-cache" not in h2, \
        ("req2 must still be served from the origin under the aggressive band "
         f"(min_uses=2), got X-Cache={h2.get('x-cache')} -- the band's min_uses "
         "did not reach the runtime, i.e. the H3c column is not wired")
    assert origin.hits == base + 2, \
        f"both sub-threshold reqs must reach the origin: {origin.hits - base}"

    # Request 3: the entry stored on req2 is now serveable.
    s, b3, h3 = fetch(ng.port, uri)
    assert h3.get("x-cache") == "HIT", f"req3 X-Cache={h3.get('x-cache')}"
    assert origin.hits == base + 2, "req3 must come from cache, not the origin"
    assert b3 == b2, "the HIT body must match the response that was stored"

    # Exactly one sub-threshold miss was skipped (req1); req2 stored.
    assert _admin_min_uses_skips(ng) - skips0 == 1, \
        f"min_uses_skips delta {_admin_min_uses_skips(ng) - skips0} != 1"


def test_min_uses_band_balanced_is_1(ng: Nginx, origin: Origin) -> None:
    """H3c: BALANCED -- the DEFAULT preset -- keeps min_uses=1, so adding the
    band column changed no existing user's caching behaviour.

    /pbb/ is `cache_turbo_preset balanced` with no min_uses directive. Request 2
    must be a HIT, exactly as it was before H3c. This is the semver guard: if a
    later edit flips the BALANCED row to 2 (the change that was explicitly NOT
    signed off), this test fails rather than silently changing the first-request
    store behaviour for every default-preset deployment."""
    uri = "/pbb/band-minuses-default"            # never fetched before
    base = origin.hits_for("/band-minuses-default")

    s, _, h1 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h1, "first miss must reach the origin"

    s, _, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT", \
        ("the balanced band must store on the FIRST miss (min_uses=1); got "
         f"X-Cache={h2.get('x-cache')} -- a band row other than aggressive was "
         "given min_uses > 1, which is a semver-visible default change")
    assert origin.hits_for("/band-minuses-default") == base + 1, "req2 must be served from cache"


def test_min_uses_unique_key_flood_bounded(ng: Nginx, origin: Origin) -> None:
    """HG-CARD-MINUSES-FLOOD: `cache_turbo_min_uses 2` still allocates one
    counter node per unique cold key, so a hostile unique-key flood must not
    grow the zone without bound.

    /mincard/ is a private 64k zone (the enforced minimum). Capacity bound,
    derived: a node carries a 32-byte key hash, an ngx_rbtree_node_t (40 bytes
    on LP64), an ngx_queue_t (16 bytes) plus bookkeeping fields (>= 40 bytes),
    so sizeof(node) >= 128 and the zone can never hold more than
    zone_size_bytes // 128 nodes. The flood is >= 8x that bound, one fetch per
    unique key, polling `entries` every 50 requests.

    Asserted: (1) `entries` never exceeds the bound, and (2) the counters were
    really allocated (peak > 0 and min_uses_skips == flood size, so the
    oracle is not vacuous); (3) no [crit]/alloc line in the error log window;
    (4) `alloc_failures` stays 0; (5) a promoted hot key touched throughout is
    still a HIT after the flood; (6) metadata is reclaimed: evictions moved and
    a second flood wave still ends under the bound.

    NEGATIVE CONTROL (observed red, see the PR body): disabling the
    evict-and-retry loop in shm_alloc_evict() (`while (0 && p == NULL && ...)`)
    makes counters un-reclaimable; the zone fills, later keys cannot allocate
    a counter, and the min_uses_skips == flood oracle fails (191 < 6144).
    """
    mp = "/mincard/"
    ep = "/_cache_mincard"
    log = ng.root / "logs" / "error.log"
    off0 = _errlog_window_start(ng)
    size = _admin_stat(ng, "zone_size_bytes", ep)
    assert size > 0, f"zone_size_bytes={size}"
    bound = size // 128
    evict0 = _admin_stat(ng, "evictions", ep)

    # Hot key: miss, miss (stores), then two HIT touches straddling a 1s
    # boundary so the coarse LRU gate lets the promotion through (same
    # priming as _s8_hot_status).
    hot = f"{mp}hot-{time.time()}"
    for i in (1, 2):
        s, _, h = fetch(ng.port, hot)
        assert s == 200 and h.get("x-ct-status") in ("MISS", "EXPIRED"), \
            f"hot prime {i}: {s} {h.get('x-ct-status')}"
    for n in (1, 2):
        time.sleep(1.2)
        s, _, h = fetch(ng.port, hot)
        assert s == 200 and h.get("x-ct-status") == "HIT", \
            f"hot touch{n}: {s} {h.get('x-ct-status')}"

    # Baseline AFTER the priming: the hot key's own misses/touches are not
    # part of the flood, so the delta below is exactly the flood's skips.
    skips0 = _admin_min_uses_skips(ng, ep)
    flood = bound * 8
    peak = 0
    nflood = 0

    def _wave(tag: str, n: int) -> None:
        nonlocal peak, nflood
        for i in range(n):
            s, _, _ = fetch(ng.port, f"{mp}u-{tag}-{i}")
            assert s == 200, f"flood {tag}-{i} -> {s}"
            nflood += 1
            if i % 50 == 49:
                st = _telemetry_stats(ng, ep)
                ent = st["entries"]
                peak = max(peak, ent)
                assert ent <= bound, \
                    f"zone unbounded: entries={ent} > bound={bound} after {nflood} unique keys"
                # HG-CARD-TELEMETRY: one locked sample; every resident node
                # but the hot ENTRY is an admission-pending counter node.
                assert st["metadata_nodes"] == ent - 1, \
                    f"metadata_nodes={st['metadata_nodes']} != entries-1={ent - 1} " \
                    f"after {nflood} unique keys"
                s, _, h = fetch(ng.port, hot)
                assert s == 200 and h.get("x-ct-status") == "HIT", \
                    f"hot key lost mid-flood after {nflood} keys: {h.get('x-ct-status')}"

    with _no_origin_delay(origin):
        _wave("a", flood)
        mid_evict = _admin_stat(ng, "evictions", ep)
        _wave("b", flood // 2)

    final = _admin_stat(ng, "entries", ep)
    print(f"  min_uses flood: keys={nflood} bound={bound} peak={peak} final={final}")
    assert 0 < peak <= bound, f"peak entries {peak} not in (0, {bound}]"
    assert final <= bound, f"entries {final} > bound {bound} after the flood"
    # Counters really were allocated: every unique first miss was a min_uses
    # skip; the mid-flood hot touches are HITs and add none.
    skipped = _admin_min_uses_skips(ng, ep) - skips0
    assert skipped == nflood, f"min_uses skips {skipped} != flood {nflood}"
    assert mid_evict - evict0 > 0, "flood forced no eviction: reclaim never ran"
    assert _admin_stat(ng, "evictions", ep) > mid_evict, \
        "second wave reclaimed nothing: counter metadata is not reclaimed"
    assert _admin_stat(ng, "alloc_failures", ep) == 0, "slab alloc failure under flood"

    s, _, h = fetch(ng.port, hot)
    assert s == 200 and h.get("x-ct-status") == "HIT", \
        f"hot key not retained after the flood: {h.get('x-ct-status')}"

    # HG-CARD-TELEMETRY: the pending gauge stays a bounded subset of entries
    # after reclaim, key creations cover every flood key, and a purge-all
    # returns both gauges to zero.
    st = _telemetry_stats(ng, ep)
    assert st["metadata_nodes"] <= st["entries"] <= bound, \
        f"after flood: pending={st['metadata_nodes']} entries={st['entries']} bound={bound}"
    assert st["key_nodes_created"] >= nflood, \
        f"key_nodes_created={st['key_nodes_created']} < flood {nflood}"
    s, b, _ = fetch(ng.port, f"{ep}?all=1", method="POST")
    assert s == 200, f"purge-all after flood -> {s} {b}"
    st = _telemetry_stats(ng, ep)
    assert st["entries"] == 0 and st["metadata_nodes"] == 0, \
        f"purge-all left entries={st['entries']} pending={st['metadata_nodes']}"

    # An unreadable error log must fail the test, never count as clean.
    with open(log, "rb") as fh:
        fh.seek(off0)
        window = fh.read().decode("latin-1")
    bad = [ln for ln in window.splitlines()
           if "[crit]" in ln or "[emerg]" in ln or "alloc" in ln.lower()]
    assert not bad, f"error log has crit/alloc lines during the flood: {bad[:3]}"


def _telemetry_stats(ng: Nginx, endpoint: str) -> dict:
    """One admin JSON snapshot that must carry the node telemetry fields; a
    build without them fails instead of reading 0 (unlike _admin_stat)."""
    s, b, _ = fetch(ng.port, endpoint)
    assert s == 200, f"{endpoint} -> {s}"
    st = json.loads(b)
    for name in ("entries", "metadata_nodes", "key_nodes_created"):
        assert isinstance(st.get(name), int), f"{endpoint} lacks integer {name}: {b[:200]}"
    return st


def _telemetry_delta(ng: Nginx, base: dict) -> tuple[int, int, int]:
    st = _telemetry_stats(ng, "/_cache_hgtele")
    return (st["metadata_nodes"] - base["metadata_nodes"],
            st["key_nodes_created"] - base["key_nodes_created"],
            st["entries"] - base["entries"])


def test_metadata_nodes_key_nodes_created(ng: Nginx, origin: Origin) -> None:
    """HG-CARD-TELEMETRY: `metadata_nodes` (gauge) counts resident
    admission-pending counter nodes; `key_nodes_created` (counter) counts every
    new L1 node, whether or not a body is later stored.

    /hgtele/ is min_uses 3 and /hgtelep/ min_uses off, both on the private
    zone hgtelez. Deltas are exact (pending, created, entries):
    K unique below-threshold misses -> (K, K, K); the 2nd miss of one key ->
    (0, 0, 0); its 3rd request stores -> (-1, 0, 0) and the 4th is a HIT;
    purging one pending key -> (-1, 0, -1); a plain key -> (0, 1, 1) and its
    HIT -> (0, 0, 0); purge-all -> pending and entries 0, created unchanged.

    NEGATIVE CONTROLS (observed red, see the PR body): dropping the
    COUNTER->ENTRY decrement in shm_store_locked() leaves the store leg at
    (0, 0, 0); dropping the key_nodes_created bump in lru_insert_new() leaves
    the first leg at (K, 0, K).
    """
    ep = "/_cache_hgtele"
    stamp = time.time_ns()
    keys = [f"/hgtele/u-{stamp}-{i}" for i in range(5)]
    k = len(keys)

    base = _telemetry_stats(ng, ep)
    for uri in keys:
        s, _, h = fetch(ng.port, uri)
        assert s == 200 and h.get("x-ct-status") != "HIT", f"{uri}: {s} {h.get('x-ct-status')}"
    assert _telemetry_delta(ng, base) == (k, k, k), \
        f"unique below-threshold misses: delta {_telemetry_delta(ng, base)} != {(k, k, k)}"

    base = _telemetry_stats(ng, ep)
    s, _, h = fetch(ng.port, keys[0])                       # 2nd miss, still pending
    assert s == 200 and h.get("x-ct-status") != "HIT", f"2nd miss: {h.get('x-ct-status')}"
    assert _telemetry_delta(ng, base) == (0, 0, 0), \
        f"2nd below-threshold miss moved {_telemetry_delta(ng, base)}"

    base = _telemetry_stats(ng, ep)
    s, _, h = fetch(ng.port, keys[0])                       # 3rd use: stores
    assert s == 200 and h.get("x-ct-status") != "HIT", f"3rd use: {h.get('x-ct-status')}"
    s, _, h = fetch(ng.port, keys[0])
    assert s == 200 and h.get("x-ct-status") == "HIT", \
        f"4th request must HIT after the store: {h.get('x-ct-status')}"
    assert _telemetry_delta(ng, base) == (-1, 0, 0), \
        f"promotion to a stored entry: delta {_telemetry_delta(ng, base)} != (-1, 0, 0)"

    base = _telemetry_stats(ng, ep)
    s, b, _ = fetch(ng.port, f"{ep}?key={keys[1]}", method="POST")
    assert s == 200 and json.loads(b).get("purged") == 1, f"purge pending key: {s} {b}"
    assert _telemetry_delta(ng, base) == (-1, 0, -1), \
        f"purge of a pending key: delta {_telemetry_delta(ng, base)} != (-1, 0, -1)"

    base = _telemetry_stats(ng, ep)
    plain = f"/hgtelep/p-{stamp}"
    s, _, h = fetch(ng.port, plain)
    assert s == 200 and h.get("x-ct-status") != "HIT", f"plain miss: {h.get('x-ct-status')}"
    assert _telemetry_delta(ng, base) == (0, 1, 1), \
        f"plain cached key: delta {_telemetry_delta(ng, base)} != (0, 1, 1)"
    base = _telemetry_stats(ng, ep)
    s, _, h = fetch(ng.port, plain)
    assert s == 200 and h.get("x-ct-status") == "HIT", f"plain HIT: {h.get('x-ct-status')}"
    assert _telemetry_delta(ng, base) == (0, 0, 0), \
        f"plain HIT moved {_telemetry_delta(ng, base)}"

    base = _telemetry_stats(ng, ep)
    s, b, _ = fetch(ng.port, f"{ep}?all=1", method="POST")
    assert s == 200, f"purge-all: {s} {b}"
    st = _telemetry_stats(ng, ep)
    assert st["metadata_nodes"] == 0 and st["entries"] == 0, \
        f"purge-all left pending={st['metadata_nodes']} entries={st['entries']}"
    assert st["key_nodes_created"] == base["key_nodes_created"], \
        "purge-all must not move the key_nodes_created counter"


def test_admin_stats_scrape_vhost_le_zone(ng: Nginx) -> None:
    """STATS-SCRAPE-ORDER: in one scrape the vhost key_nodes_created sum is at
    most the zone key_nodes_created, even with a creation in flight.

    Zone scrz has one vhost slot (/scrz/, never requested), so both counters
    move only through /_cache_scrz's TEST_FAULTS hook: it bumps the zone then
    the slot counter (lru_insert_new()'s order) between the scrape's vhost and
    zone samples. Reading the slots first, each reply shows the zone one ahead
    of the vhost sum, and the next scrape shows both moved by one.

    NEGATIVE CONTROL (observed red, see the PR body): sampling the zone
    counters before the vhost slots puts the vhost sum one above the zone in
    the same reply.
    """
    def scrape() -> tuple[int, int]:
        s, b, _ = fetch(ng.port, "/_cache_scrz")
        assert s == 200, f"/_cache_scrz: {s} {b}"
        d = json.loads(b)
        assert len(d["vhosts"]) == 1, f"scrz must keep exactly one vhost slot: {d['vhosts']}"
        return d["key_nodes_created"], sum(v["key_nodes_created"] for v in d["vhosts"])

    zone1, vhost1 = scrape()
    assert vhost1 <= zone1, f"one scrape read vhost sum {vhost1} > zone {zone1}"
    assert zone1 - vhost1 == 1, f"in-scrape creation: zone {zone1} vhost sum {vhost1}"
    zone2, vhost2 = scrape()
    assert vhost2 <= zone2, f"one scrape read vhost sum {vhost2} > zone {zone2}"
    assert (zone2 - zone1, vhost2 - vhost1) == (1, 1), \
        f"the fault must move zone and vhost by one each: {(zone1, vhost1, zone2, vhost2)}"


def test_min_uses_directive_beats_band(ng: Nginx, origin: Origin) -> None:
    """H3c: an explicit cache_turbo_min_uses overrides the resolved preset band,
    the same raw/effective split as valid/beta/lock_ttl/stale_mult.

    /pmu/ is `cache_turbo_preset aggressive` (band min_uses=2) plus an explicit
    `cache_turbo_min_uses 1`. The directive must win, so request 2 is a HIT --
    whereas /pab/ (same preset, no directive) needs three requests to get one.
    Without the raw/effective wiring the band would win and req2 would miss."""
    uri = "/pmu/beats-band"                      # never fetched before
    base = origin.hits_for("/beats-band")

    s, _, h1 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h1, "first miss must reach the origin"

    s, _, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT", \
        ("explicit cache_turbo_min_uses 1 must beat the aggressive band's 2, so "
         f"req2 is a HIT; got X-Cache={h2.get('x-cache')} -- the directive lost "
         "to the band, i.e. min_uses_raw is not resolving ahead of band->min_uses")
    assert origin.hits_for("/beats-band") == base + 1, "req2 must be served from cache"


def test_min_uses_rejects_out_of_range(ng: Nginx) -> None:
    """H3c: cache_turbo_min_uses is range-checked at config time.

    `0` is the arm that matters: merge_loc_conf used to coerce a value < 1 up to
    1, so accepting a literal 0 would silently mean "store on the first miss"
    rather than whatever the operator intended by it. Rejecting at parse keeps
    the directive honest -- the same lesson as stale_mult. Boundaries 1 and 32
    must stay accepted so an off-by-one range check fails here."""
    anchor = "cache_turbo_min_uses 3;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1, ng.redis_port,
        ng.redis_auth_port, ng.redis_password, ng.redis_tls_port,
        ng.redis_tls_ca, ng.memcached_port), \
        f"test fixture missing anchor {anchor!r}"

    # in-range-check arm: parses as a number, refused by the bounds
    for bad in ("0", "33"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_min_uses {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_min_uses {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "out of range" in r.stdout, \
            f"missing/odd range diagnostic for {bad}:\n{r.stdout}"

    # parse arm: ngx_atoi has no sign handling, so a negative never reaches the
    # bounds check and surfaces as "bad value" -- rejected, different diagnostic.
    # Pinned separately so a later editor cannot collapse the two paths.
    for bad in ("-1", "abc"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_min_uses {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_min_uses {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "bad value" in r.stdout, \
            f"missing/odd bad-value diagnostic for {bad}:\n{r.stdout}"

    # both boundaries stay legal
    for good in ("1", "32"):
        r = _config_test_result(
            ng, lambda c, g=good: c.replace(
                anchor, f"cache_turbo_min_uses {g};", 1))
        assert r.returncode == 0, \
            f"cache_turbo_min_uses {good} (a legal boundary) was rejected:\n{r.stdout}"


def _recent_memo_skips(ng: Nginx, limit: int = 8) -> str:
    """Tail the URIs most recently skipped by a negative memo, for diagnostics.

    Reads the module's own `L2 GET skipped by negative memo "<uri>"` debug line
    out of logs/error.log. Only produces anything when the harness ran with
    TEST_CT_ERRLOG=debug (see _errlog_level) -- otherwise those lines are below
    the log level and this returns a hint saying so.

    Diagnostic only: never assert on this. It exists so that a failure of a
    ZONE-GLOBAL counter assertion names the uri that actually bumped the
    counter, rather than leaving the reader to bisect the suite.
    """
    log = ng.root / "logs" / "error.log"
    try:
        text = log.read_text(errors="replace")
    except OSError as exc:
        return f"<error.log unreadable: {exc}>"
    hits = re.findall(r'L2 GET skipped by negative memo "([^"]*)"', text)
    if not hits:
        return ("<none logged -- re-run with TEST_CT_ERRLOG=debug>"
                if _errlog_level() != "debug" else "<none logged at debug>")
    return ", ".join(hits[-limit:])


def _admin_l2_neg_skips(ng: Nginx, endpoint: str = "/_cache") -> int:
    """L13: count of L2 GETs skipped by a live negative memo (admin stats).

    ⚠ `l2_neg_skips` is PER-ZONE (z->sh->l2_neg_skips) and the admin handler
    emits exactly ONE zone's stats, so `endpoint` must name the admin location
    bound to the zone the location under test uses -- /_cache is
    `cache_turbo_admin main`, /_cache_l2neg is `cache_turbo_admin l2negz`.
    Reading the wrong one yields a counter the test never writes, which turns
    an `== 0` assertion permanently true (SUITE-1)."""
    import json
    _, b, _ = fetch(ng.port, endpoint)
    return int(json.loads(b).get("l2_neg_skips", 0))


def test_l2_negative_ttl_skips_repeat_get(ng: Nginx, origin: Origin,
                                          redis: RedisServer) -> None:
    """L13: after an L2 GET misses, a memo makes the next cold request for the
    same key skip the round-trip entirely.

    This measures the thing that actually changed -- the number of Redis
    connections the module opens -- NOT merely that the response is still
    correct. A test asserting only status/body would pass with or without the
    memo (the L9 lesson: a perf change needs a test that observes the op count).

    /l2neg/ has no keepalive, so each L2 op is exactly one accepted connection,
    and its min_uses 4 keeps the key below the store threshold -- so both
    requests stay on the cold-miss path that consults L2, rather than the second
    becoming an L1 HIT that trivially avoids Redis for the wrong reason."""
    uri = f"/l2neg/nomemo-{time.time()}"

    # Request 1 primes the memo: a real L2 GET that misses. Measure it alone --
    # redis.cli() shells out and opens its OWN connection, so any bookkeeping
    # between two readings would be counted as module traffic.
    before = _redis_conns_received(redis)
    s1, _, _ = fetch(ng.port, uri)
    assert s1 == 200, f"req1 status {s1}"
    time.sleep(0.4)                       # let the write-through SET settle
    first = _redis_conns_received(redis) - before
    assert first >= 1, \
        f"req1 must actually consult L2 (Redis conns delta {first} < 1)"

    # Request 2 is inside the 3s window: the memo must suppress the GET. A
    # write-through SET may still occur, so assert strictly fewer ops, not zero.
    # /_cache_l2neg, not /_cache: /l2neg/ lives in the private `l2negz` zone and
    # l2_neg_skips is per-zone, so /_cache (bound to `main`) would report a
    # counter this location never touches -- making this `>= 1` permanently
    # FALSE rather than trivially true (SUITE-1).
    skips0 = _admin_l2_neg_skips(ng, "/_cache_l2neg")
    before = _redis_conns_received(redis)
    s2, _, _ = fetch(ng.port, uri)
    assert s2 == 200, f"req2 status {s2}"
    time.sleep(0.4)
    second = _redis_conns_received(redis) - before

    assert second < first, \
        (f"req2 opened {second} Redis connections vs req1's {first} -- the "
         "negative memo did not suppress the repeat L2 GET")
    assert _admin_l2_neg_skips(ng, "/_cache_l2neg") - skips0 >= 1, \
        ("l2_neg_skips did not rise: the request avoided Redis for some other "
         "reason than the memo, so this test is not measuring the memo")


def test_l2_negative_ttl_expires(ng: Nginx, origin: Origin,
                                 redis: RedisServer) -> None:
    """L13: the memo is a BOUNDED-staleness window, not a permanent off-switch.

    The whole coherence story for this feature is "the memo expires", so the
    expiry is the load-bearing assertion: once cache_turbo_l2_negative_ttl
    seconds pass, the next request must consult L2 for real again and pick up
    anything a peer stored meanwhile. Without expiry (or with the window sliding
    forward on every memoed request) L2 would stay switched off for a hot-but-
    absent key forever -- the exact failure the re-arm guard prevents."""
    # /l2neglife/ + a "ccnostore" URI: DEFAULT min_uses (1) so the full cold path
    # including claim() runs -- claim() is what marks the node `refreshing` and is
    # the mechanism the memo-masking bug rode on, so a location with a raised
    # min_uses cannot exercise it at all (see the location comment). The
    # uncacheable origin response is what keeps the key off the store path so
    # later requests do not turn into L1 HITs.
    uri = f"/l2neglife/ccnostore-expiry-{time.time()}"

    fetch(ng.port, uri)                   # arm the memo with a real GET
    time.sleep(0.4)

    skips0 = _admin_l2_neg_skips(ng, "/_cache_l2neglife")
    fetch(ng.port, uri)                   # inside the window: skipped
    assert _admin_l2_neg_skips(ng, "/_cache_l2neglife") - skips0 >= 1, \
        "the second request should have been memo-skipped (window is 3s)"

    # Keep requesting ACROSS the whole window. Each of these is memo-skipped, and
    # each is therefore a chance for a buggy build to re-stamp l2_neg_until from
    # a miss it only "knew about" because of the memo -- which would slide the
    # window forward indefinitely and never let the expiry below happen. A single
    # mid-window request cannot detect that: the window would slide by only the
    # sleep length and the final wait would still clear it.
    # Hammer the key for LONGER than the 3s window, faster than the window, so
    # every request lands while the memo is still live. In a correct build the
    # memo is armed once and expires 3s after that first REAL miss -- mid-burst
    # -- so the tail of this loop is already consulting L2 again. In a build
    # that re-arms from memoed misses, l2_neg_until is pushed forward by every
    # request and the memo never dies while traffic continues.
    #
    # The detection therefore has to happen DURING the burst, not after it:
    # once requests stop, even a slid window lapses within one TTL, so any
    # "sleep then check" ending would pass on both builds.
    # The memo was armed once, at the first real miss. It must therefore DIE
    # mid-burst, ~3s in, and every later request in the burst must consult L2 for
    # real. Record when skips stop rising: that is the memo's true death.
    #
    # This assertion is what makes the !l2_neg_skipped re-arm guard testable. It
    # was impossible before the L13-fix (memo lifetime collapsed to ~1 request, so
    # the window was re-armed from a REAL miss every time and a guard-removed
    # Measure the memo's lifetime by counting GET COMMANDS ON THE WIRE.
    #
    # ⚠ Neither of the obvious signals works here, and both were tried:
    #
    # 1. l2_neg_skips is NOT a per-request counter. It is bumped on the skip
    #    branch in the request handler, which only runs on a request's FIRST entry
    #    with !l2_done. Measured directly (2026-07-19) it rises exactly ONCE for a
    #    key and then stays flat for the whole window while the memo keeps
    #    declining every GET -- so "skips stopped rising" means "the first skip
    #    happened", not "the memo died". Existing assertions on it are all `>= 1`
    #    liveness checks, which is why the flatness never surfaced before.
    #
    # 2. Redis CONNECTION count cannot see it either: with the memo working a
    #    request does 0 GETs + 1 write-through SET, and with the memo dead it does
    #    1 GET + 0 SETs. Both are exactly one connection on a keepalive-less
    #    location, so the metric is blind to the thing under test.
    #
    # MONITOR is the instrument that distinguishes them -- the same reason the
    # keepalive tests use it: a wire-level negative that a state query cannot show.
    with redis.start_monitor() as mon:
        t_start = time.time()
        t_end = t_start + 5.0
        samples = []      # (elapsed, GET commands issued for that request)
        statuses = []
        # 0.3s pacing: ~17 requests over 5s, enough samples to locate the memo's
        # death inside a 3s window. The key never stores (uncacheable origin
        # response), so request count is not bounded by min_uses here.
        while time.time() < t_end:
            mon.checkpoint()
            _s, _b, hdrs = fetch(ng.port, uri)
            time.sleep(0.3)   # let the request's L2 ops reach the wire
            samples.append((time.time() - t_start,
                            mon.commands_seen().count("GET")))
            statuses.append((hdrs.get("x-cache") or hdrs.get("X-Cache") or "-"))

    # ⚠ GUARD: prove the burst stayed on the path under test before reading
    # anything into its L2 traffic. If the key gets STORED mid-burst, every later
    # request is a plain L1 HIT that issues no L2 GET -- which is indistinguishable
    # from "the memo is alive" by GET count alone, and would make this test pass
    # for entirely the wrong reason. That is exactly what happened on the original
    # /l2neg/ location (min_uses 4 < burst length); see the location comment.
    assert "HIT" not in statuses, (
        f"the key was CACHED during the burst (X-Cache sequence: {statuses}) -- "
        "later requests never reached the L2 path, so the GET counts below say "
        "nothing about the memo. Raise min_uses on this location above the "
        "request count.")

    # While the memo is live the module issues NO GET; once it expires, GETs
    # resume. The last silent sample marks the memo's death.
    quiet = [t for t, n in samples if n == 0]
    talked = [t for t, n in samples if n > 0]
    memo_lifetime = max(quiet) if quiet else 0.0

    assert quiet, (
        f"every request in the burst issued an L2 GET ({samples}) -- the memo "
        "never suppressed a single GET, so it is not working at all")

    # It must have lived a MEANINGFUL fraction of its 3s window, not ~1 request.
    # This is the direct regression test for the memo-lifetime defect: before the
    # L13-fix the memo covered about ONE request (~0.2s) instead of ~3s.
    assert memo_lifetime > 1.5, (
        f"the memo stopped suppressing L2 GETs after only {memo_lifetime:.1f}s of a "
        f"3s window (per-request GET counts: {samples}) -- it is being destroyed "
        "or masked early, so the feature is largely a no-op (CodeRabbit CR-A / "
        "Codex #4 on PR #77)")

    # ...and it must actually DIE inside the burst. A build that re-arms from
    # memoed misses slides l2_neg_until forward on every request, so L2 stays
    # switched off for a hot-but-absent key indefinitely. Detection has to happen
    # DURING the burst: once traffic stops, even a slid window lapses within one
    # TTL and a "sleep then check" ending would pass on both builds. This is the
    # assertion that finally makes the !l2_neg_skipped re-arm guard testable -- it
    # was impossible while the memo only survived ~1 request.
    assert talked, (
        f"no request in a 5s burst issued an L2 GET (per-request GET counts: "
        f"{samples}) -- the 3s memo never expired, so l2_neg_until is sliding "
        "forward on memoed misses and L2 is effectively disabled for this key "
        "(the !l2_neg_skipped re-arm guard is not working)")

    time.sleep(3.2)                       # memo ttl 3s + margin (0.3s already spent)
    skips1 = _admin_l2_neg_skips(ng, "/_cache_l2neglife")
    before = _redis_conns_received(redis)
    s, _, _ = fetch(ng.port, uri)
    assert s == 200, f"post-expiry status {s}"
    time.sleep(0.4)
    # _redis_conns_received() opens its OWN redis-cli connection, counted in
    # Redis' total_connections_received. The `before` probe's connection cancels
    # (it is in both reads); THIS probe's does not, so it inflates the delta by
    # exactly 1. Subtract it -- otherwise `>= 1` can never fail even when nginx
    # opened ZERO L2 connections, i.e. the "memo never expires, L2 stays off"
    # bug this is meant to catch ([[feedback-negative-control-or-it-isnt-a-test]]).
    nginx_l2_conns = _redis_conns_received(redis) - before - 1

    assert nginx_l2_conns >= 1, \
        (f"after the memo expired the request opened {nginx_l2_conns} Redis "
         "connections -- the memo is not expiring, so L2 is effectively disabled "
         "for this key")
    assert _admin_l2_neg_skips(ng, "/_cache_l2neglife") - skips1 == 0, \
        ("an expired memo must not count as a skip"
         "\n  NOTE l2_neg_skips is per-zone and /l2neglife/ has a PRIVATE zone"
         " (l2neglifez, s128), read here via /_cache_l2neglife. It is the only"
         " location that can WRITE that counter, so a non-zero delta is this"
         " uri's own memo -- it cannot be a sibling memo test bleeding into the"
         " window, which is what this assertion used to fail on while"
         " /l2neglife/ and /l2negmu/ both sat in `main`."
         f"\n  recently skipped keys: {_recent_memo_skips(ng, limit=8)}"
         "\n  ⚠ That key list is tailed from the WHOLE error.log, not this"
         " assertion's window, so an unrelated uri in it may predate the test"
         " entirely -- a hint, not evidence. Re-run with TEST_CT_ERRLOG=debug.")


def test_l2_negative_ttl_with_min_uses(ng: Nginx, origin: Origin,
                                       redis: RedisServer) -> None:
    """L13: the memo and min_uses share ONE counter node, so they must not
    clobber each other.

    /l2negmu/ sets min_uses 3 plus a 3s memo. Both requests below stay BELOW the
    threshold, so each one both counts a min_uses skip and (after the first)
    consults the memo -- the two features writing to the same node on the same
    request, which is the state that would break if l2_neg_set overwrote
    miss_count or count_miss reset l2_neg_until.

    The threshold must exceed the request count: with min_uses 2 the second
    request PASSES the gate and stores, so it legitimately records no skip and
    the interaction never gets exercised."""
    uri = f"/l2negmu/shared-node-{time.time()}"

    fetch(ng.port, uri)                   # miss 1: arms memo, counts 1
    time.sleep(0.4)

    skips0 = _admin_l2_neg_skips(ng, "/_cache_l2negmu")
    mu0 = _admin_min_uses_skips(ng, "/_cache_l2negmu")

    s, _, _ = fetch(ng.port, uri)         # miss 2 within the window
    assert s == 200, f"req2 status {s}"

    assert _admin_l2_neg_skips(ng, "/_cache_l2negmu") - skips0 >= 1, \
        "the memo stopped working once min_uses shared the node"
    assert _admin_min_uses_skips(ng, "/_cache_l2negmu") - mu0 >= 1, \
        "min_uses stopped counting once the memo shared the node"


def test_l2_negative_ttl_not_armed_by_outage(ng: Nginx, origin: Origin,
                                             redis: RedisServer) -> None:
    """L13-fix (Codex #5): an L2 OUTAGE must not arm the negative memo.

    The memo asserts "L2 does not have this key". A failed round-trip does not
    establish that -- it establishes nothing. Arming on failure is fail-slow
    amplification: every failed GET arms a memo, the memos then suppress the very
    GETs that would notice L2 coming back, and the cache stays switched off for up
    to l2_negative_ttl PAST recovery.

    So: take Redis down, drive requests (each one a connect failure, formerly
    indistinguishable from a miss), bring it back, and require that the next
    request consults L2 for real. A build that memoes transport failures skips it
    instead, and l2_neg_skips rises.

    This is precisely the scenario 5/5 green CI could not see before: the suite
    never induced an L2 outage, so the defect passed every existing assertion."""
    uri = f"/l2negout/outage-{time.time()}"

    redis.stop()
    outage_start = time.monotonic()
    try:
        # Each request now fails to reach L2. Formerly every one of these armed a
        # memo asserting the key was absent.
        for _ in range(3):
            s, _, _ = fetch(ng.port, uri)
            assert s == 200, \
                f"request during L2 outage returned {s}; origin must still serve"
    finally:
        redis.start()

    # Redis is back. The next request MUST consult it -- that is how recovery is
    # noticed. Assert on the skip counter (did the memo suppress it?), not merely
    # on the status, which is 200 either way.
    skips0 = _admin_l2_neg_skips(ng, "/_cache_l2negout")
    s, _, _ = fetch(ng.port, uri)
    assert s == 200, f"post-recovery status {s}"
    elapsed = time.monotonic() - outage_start

    # ⚠ Codex MAJOR-1: delta == 0 is only EVIDENCE while a memo armed by the
    # outage would still be live. If the restart outran the memo, a build WITH
    # the arm-on-failure bug also reports 0 -- the assertion below would pass
    # for the wrong reason and this test would silently stop guarding anything.
    # /l2negout/ uses a 60s memo precisely so this cannot happen; if it ever
    # does, fail LOUDLY here rather than reporting a meaningless pass.
    assert elapsed < 30, (
        f"outage window + restart took {elapsed:.1f}s, which is close enough to "
        "/l2negout/'s 60s l2_negative_ttl that a memo armed by the outage could "
        "have expired on its own. The delta assertion below would then pass even "
        "with the bug present, so this run proves nothing -- treat it as "
        "INCONCLUSIVE and raise the memo, do not relax the check.")

    delta = _admin_l2_neg_skips(ng, "/_cache_l2negout") - skips0
    assert delta == 0, (
        "an L2 outage armed the negative memo: the post-recovery request was "
        "memo-skipped instead of re-consulting L2, so a transient outage keeps L2 "
        "switched off for up to l2_negative_ttl afterwards (Codex #5)"
        f"\n  l2_neg_skips delta={delta} (expected 0), this test's uri={uri}"
        f"\n  recently skipped keys: {_recent_memo_skips(ng, limit=8)}"
        "\n  NOTE l2_neg_skips is per-zone and /l2negout/ has a PRIVATE zone"
        " (l2negoutz), read here via /_cache_l2negout. /l2negout/ is the only"
        " location that can WRITE that counter (the admin location is bound to"
        " the same zone but only reads it), so a non-zero delta is this uri's"
        " own memo and cannot be another location bleeding into the window."
        "\n  ⚠ The key list above is tailed from the WHOLE error.log, not from"
        " this assertion's window, so an unrelated uri in it may predate the"
        " test entirely -- it is a hint, not evidence. Re-run with"
        " TEST_CT_ERRLOG=debug to populate it.")


def test_min_uses_counter_survives_uncacheable(ng: Nginx, origin: Origin,
                                               redis: RedisServer) -> None:
    """L13-fix (CodeRabbit CR-B): an uncacheable response must not reset the
    min_uses counter.

    unstub() frees the leftover cold-miss stub when a winner's response turns out
    non-cacheable. A min_uses counter node has the same body-less shape as that
    stub, so a shape-based predicate freed it too -- silently discarding the
    accumulated miss_count and restarting the threshold from zero. A key that is
    requested repeatedly would then never reach min_uses and never get cached.

    /l2negmu/ sets min_uses 3. The URI contains "ccnostore", which makes the test
    origin answer `Cache-Control: no-store` -- a genuinely uncacheable response,
    so every request runs the non-cacheable winner teardown in unstub(). Then
    assert the counter still climbs: the min_uses skips must stop once the
    threshold is crossed. If the counter were being reset by that teardown, every
    request would keep skipping forever."""
    uri = f"/l2negmu/ccnostore-{time.time()}"

    # Five requests against a min_uses 3 location. In a correct build the counter
    # survives each uncacheable teardown, crosses 3, and the LAST requests record
    # no further min_uses skip. In a resetting build every request skips.
    # 0.3s between requests: each uncacheable response runs the cold-miss teardown,
    # and the next request must not race the winner's unstub(). At 0.1s this test
    # intermittently hit a still-claimed stub and parked, timing the suite out on
    # roughly one run in three.
    #
    # !! The sleep is a NUISANCE REDUCER, not the thing that makes this safe, and
    # it never was: lock_ttl on /l2negmu/ is 1s, so a 0.3s gap still lands well
    # inside the previous request's claim window by construction. Parking here is
    # REACHABLE and expected -- count_miss() returns NGX_OK (not NGX_DECLINED) when
    # it finds a live stub, precisely so claim() can turn this request into a
    # waiter (shm.c, "Proceed so the caller's claim() makes this request a
    # waiter"). No concurrency is needed to get a waiter in this serial test.
    # What keeps that park from failing the test is cache_turbo_lock_timeout 2s
    # on the location, which bounds the park strictly under fetch()'s 5s client
    # timeout. Both were 5s until 2026-07-20, which is the real source of the
    # "1 in N" red on slow CI runners -- not the sleep, and not unstub().
    skips_seen = []
    for _ in range(5):
        mu0 = _admin_min_uses_skips(ng, "/_cache_l2negmu")
        s, _, _ = fetch(ng.port, uri)
        assert s == 200, f"status {s}"
        skips_seen.append(_admin_min_uses_skips(ng, "/_cache_l2negmu") - mu0)
        time.sleep(0.3)

    assert skips_seen[0] >= 1, (
        f"first request recorded no min_uses skip ({skips_seen}) -- min_uses is "
        "not gating this location, so this test is not measuring the counter")
    assert skips_seen[-1] == 0, (
        f"min_uses skips per request across 5 requests: {skips_seen}. The counter "
        "never crossed its threshold of 3, i.e. it is being reset by the "
        "uncacheable-response teardown in unstub() (CodeRabbit CR-B on PR #77)")


def test_l2_negative_ttl_rejects_out_of_range(ng: Nginx) -> None:
    """L13: cache_turbo_l2_negative_ttl is range-checked at config time.

    Unlike min_uses/stale_mult, `0` is LEGAL here and means off (it is the
    default, and merge does not coerce it), so 0 is pinned as accepted -- if a
    later edit copies the min_uses setter wholesale it would start rejecting the
    documented way to disable the feature, and this test catches that. 61 is
    rejected because the memo has no invalidation channel: the cap is what keeps
    a typo from disabling L2 for a long window."""
    anchor = "cache_turbo_l2_negative_ttl  3;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1, ng.redis_port,
        ng.redis_auth_port, ng.redis_password, ng.redis_tls_port,
        ng.redis_tls_ca, ng.memcached_port), \
        f"test fixture missing anchor {anchor!r}"

    # in-range-check arm: parses as a number, refused by the bounds
    for bad in ("61", "3600"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_l2_negative_ttl {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_l2_negative_ttl {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "out of range" in r.stdout, \
            f"missing/odd range diagnostic for {bad}:\n{r.stdout}"

    # parse arm: ngx_atoi has no sign handling, so a negative surfaces as a
    # "bad value" rather than reaching the bounds check. Pinned separately so a
    # later editor cannot collapse the two diagnostics into one.
    for bad in ("-1", "abc"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_l2_negative_ttl {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_l2_negative_ttl {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "bad value" in r.stdout, \
            f"missing/odd bad-value diagnostic for {bad}:\n{r.stdout}"

    # 0 (off, the default) and both real boundaries stay legal
    for good in ("0", "1", "60"):
        r = _config_test_result(
            ng, lambda c, g=good: c.replace(
                anchor, f"cache_turbo_l2_negative_ttl {g};", 1))
        assert r.returncode == 0, \
            (f"cache_turbo_l2_negative_ttl {good} (legal) was rejected:\n{r.stdout}")


def test_keep_stale_config_parse(ng: Nginx) -> None:
    """S2.1: cache_turbo_keep_stale <off|time|forever> -- PARSER ONLY, no
    runtime read yet (that is S2.2). Cover every accept/reject arm named in
    the plan: off, a plain time, forever, an invalid token, and a duplicate
    directive in one block. The negative control for each reject case is the
    literal expected diagnostic string, not merely a nonzero exit -- nginx -t
    failing for the WRONG reason would pass a bare-returncode assertion."""
    anchor = "cache_turbo_valid 30s;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1), \
        f"test fixture missing anchor {anchor!r}"

    # accept: off (the default spelling)
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor, anchor + "\n            cache_turbo_keep_stale off;", 1))
    assert r.returncode == 0, \
        f"cache_turbo_keep_stale off was rejected:\n{r.stdout}"

    # accept: bare 0 as a synonym for off (NOT forever -- see handler comment)
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor, anchor + "\n            cache_turbo_keep_stale 0;", 1))
    assert r.returncode == 0, \
        f"cache_turbo_keep_stale 0 was rejected:\n{r.stdout}"

    # accept: a plain time value
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor, anchor + "\n            cache_turbo_keep_stale 1h;", 1))
    assert r.returncode == 0, \
        f"cache_turbo_keep_stale 1h was rejected:\n{r.stdout}"

    # accept: forever
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor, anchor + "\n            cache_turbo_keep_stale forever;",
            1))
    assert r.returncode == 0, \
        f"cache_turbo_keep_stale forever was rejected:\n{r.stdout}"

    # reject: invalid token (neither off/forever nor a parseable time)
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor, anchor + "\n            cache_turbo_keep_stale bogus;",
            1))
    assert r.returncode != 0, \
        f"cache_turbo_keep_stale bogus was accepted by nginx -t:\n{r.stdout}"
    assert "bad value" in r.stdout, \
        f"missing/odd bad-value diagnostic:\n{r.stdout}"

    # reject: duplicate directive in the same block
    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor,
            anchor
            + "\n            cache_turbo_keep_stale 1h;"
              "\n            cache_turbo_keep_stale 2h;",
            1))
    assert r.returncode != 0, \
        f"duplicate cache_turbo_keep_stale was accepted:\n{r.stdout}"
    assert "is duplicate" in r.stdout, \
        f"missing duplicate diagnostic:\n{r.stdout}"

    # negative control: the pristine (unmutated) config must still pass, or
    # every reject arm above is vacuous (a config broken for an unrelated
    # reason fails all of them regardless of this directive).
    r = _config_test_result(ng, lambda c: c, expect_unchanged=True)
    assert r.returncode == 0, \
        f"pristine config (no mutation) failed nginx -t:\n{r.stdout}"


def test_use_stale_config_parse(ng: Nginx) -> None:
    """S4.1: cache_turbo_use_stale <off|error|timeout|http_NNN...> --
    PARSER ONLY, no runtime read yet (that is S4.2). Cover every token
    individually, a multi-token combination, off, an invalid token, and a
    duplicate directive. Each reject case asserts the literal diagnostic
    string, not just a nonzero exit, so a config broken for the wrong reason
    cannot pass as "correctly rejected"."""
    anchor = "cache_turbo_valid 30s;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1), \
        f"test fixture missing anchor {anchor!r}"

    def with_directive(cfg: str, directive: str) -> str:
        assert anchor in cfg, f"test fixture missing {anchor!r}"
        return cfg.replace(anchor, anchor + "\n            " + directive, 1)

    # accept: each individual token
    for token in ("off", "error", "timeout", "http_403", "http_404",
                  "http_429", "http_500", "http_502", "http_503",
                  "http_504"):
        r = _config_test_result(
            ng, lambda c, _t=token: with_directive(
                c, f"cache_turbo_use_stale {_t};"))
        assert r.returncode == 0, \
            f"cache_turbo_use_stale {token} was rejected:\n{r.stdout}"

    # accept: multi-token combination
    r = _config_test_result(
        ng, lambda c: with_directive(
            c, "cache_turbo_use_stale error timeout http_404 http_500;"))
    assert r.returncode == 0, \
        f"multi-token cache_turbo_use_stale was rejected:\n{r.stdout}"

    # reject: off combined with another token
    r = _config_test_result(
        ng, lambda c: with_directive(c, "cache_turbo_use_stale off http_500;"))
    assert r.returncode != 0, \
        f"cache_turbo_use_stale off + http_500 was accepted:\n{r.stdout}"
    assert "cannot be combined" in r.stdout, \
        f"missing off-combination diagnostic:\n{r.stdout}"

    # reject: invalid token
    r = _config_test_result(
        ng, lambda c: with_directive(c, "cache_turbo_use_stale bogus;"))
    assert r.returncode != 0, \
        f"cache_turbo_use_stale bogus was accepted by nginx -t:\n{r.stdout}"
    assert "invalid value" in r.stdout, \
        f"missing invalid-value diagnostic:\n{r.stdout}"

    # reject: duplicate directive in the same block
    r = _config_test_result(
        ng, lambda c: with_directive(
            c,
            "cache_turbo_use_stale http_500;"
            "\n            cache_turbo_use_stale http_502;"))
    assert r.returncode != 0, \
        f"duplicate cache_turbo_use_stale was accepted:\n{r.stdout}"
    assert "is duplicate" in r.stdout, \
        f"missing duplicate diagnostic:\n{r.stdout}"

    # accept: server-level directive inherited by a location that does not
    # override it, and a location-level override alongside it. This is the
    # only part of the create/merge path observable from a config test.
    r = _config_test_result(
        ng, lambda c: with_directive(c, "cache_turbo_use_stale http_404;"))
    assert r.returncode == 0, \
        f"server-scope cache_turbo_use_stale was rejected:\n{r.stdout}"

    # reject: tokens are matched by exact bytes, so a case variant is not a
    # silently-accepted synonym.
    for bad in ("HTTP_500", "Off", "Error"):
        r = _config_test_result(
            ng, lambda c, _b=bad: with_directive(
                c, f"cache_turbo_use_stale {_b};"))
        assert r.returncode != 0, \
            f"cache_turbo_use_stale {bad} was accepted (case folding?):\n{r.stdout}"
        assert "invalid value" in r.stdout, \
            f"missing invalid-value diagnostic for {bad}:\n{r.stdout}"

    # negative control: the pristine (unmutated) config must still pass, or
    # every reject arm above is vacuous.
    r = _config_test_result(ng, lambda c: c, expect_unchanged=True)
    assert r.returncode == 0, \
        f"pristine config (no mutation) failed nginx -t:\n{r.stdout}"

    # ⚠ KNOWN COVERAGE GAP -- do not read this test as validating the mask.
    # Nothing reads clcf->use_stale yet (that is S4.2), so no config test can
    # observe the VALUE any token produces. These arms prove only that the
    # grammar accepts/rejects the right strings. Mutations that survive this
    # test unchanged: mapping every token to the same bit, swapping two token
    # bits, dropping ANY_5XX from USE_STALE_DEFAULT, or breaking the
    # UNSET-vs-0 merge. Those invariants become observable only once S4.2
    # gives the mask a behavioural effect, and the S4.2 tests -- not these --
    # are what must pin them down. See the S4.1 entry in issues.md.


@contextlib.contextmanager
def _no_origin_delay(origin: Origin) -> collections.abc.Iterator[None]:
    """Serial cold-GET churn does not depend on the 0.05s regeneration window
    (no single-flight / lock_waits / burst oracle), so run it against a
    zero-delay origin and ALWAYS restore the suite baseline for whatever runs
    next: a leaked 0.0 would make every later burst test vacuous."""
    origin.delay = 0.0
    try:
        yield
    finally:
        origin.reset_delay()


def test_lru_eviction(ng: Nginx, origin: Origin) -> None:
    """R6: with a tiny zone, old entries are evicted, not 500s."""
    # hammer many distinct keys through the tiny zone; must all 200, no errors
    with _no_origin_delay(origin):
        for i in range(200):
            s, _, _ = fetch(ng.port, f"/e/{i}")
            assert s == 200, f"/e/{i} returned {s}"


def test_p1_coarse_lru_splice_keeps_hot_key_resident(ng: Nginx,
                                                     origin: Origin) -> None:
    """P1: the LRU head-splice on a HIT is coarse-gated (re-splice only when
    now - last_access >= 1s) so a key hammered many times per second does not
    re-write the shared LRU list every hit. The gate must NOT let a genuinely
    hot key drift toward the eviction tail: after being hammered fast and then
    surviving waves of cold-key eviction churn, the hot key must still be
    resident (X-CT-Status HIT), proving the coarse splice still promotes it.

    Runs on /p1spl/, a private small 64k zone (like the S8 zones): on the 8m /e/
    zone 3x250 cold keys never evicted anything, so a product that skipped
    EVERY coarse splice still passed (CT-P1-SPLICE-TEST-VACUOUS).

    Exact mechanism: the zone is segmented-LRU by default, so two touches that
    straddle real 1s boundaries splice the key and then PROMOTE it to the
    PROTECTED segment; scan churn only walks probation. If the splice is
    skipped the key stays at its probation position and the churn evicts it.
    So this test pins "the coarse gate still lets the splice (and with it the
    promotion) through", not the flat re-head alone.

    Positive assertion on $cache_turbo_status (HIT/STALE), never
    header-absence -- a vanished status header would read as a pass otherwise.
    Sabotage check: if the coarse gate wrongly skipped ALL splices, the post-
    churn fetch would MISS (cold origin fill)."""
    import time
    hot = "/p1spl/p1-hot"

    # Prime the hot key, then hammer it fast so almost every hit lands inside the
    # same 1s window and exercises the coarse-splice SKIP path (the whole point
    # of P1 -- these hits must NOT re-splice the LRU list).
    s, _, _ = fetch(ng.port, hot)
    assert s == 200, f"prime {hot} -> {s}"
    for _ in range(300):
        s, _, _ = fetch(ng.port, hot)
        assert s == 200, f"hot hammer {hot} -> {s}"

    # Two touches, each after a real >1s gap: the coarse gate splices only when
    # now - last_access >= 1, and a new node starts at last_access = now, so
    # WITHOUT the gaps fast-loopback re-touches would fall in the same time_t
    # second, skip every promotion, and the test could pass without ever
    # exercising the splice. The second splice promotes the key to PROTECTED.
    for n in (1, 2):
        time.sleep(1.2)                  # cross a 1s boundary -> splice fires
        s, _, _ = fetch(ng.port, hot)
        assert s == 200, f"hot touch{n} {hot} -> {s}"

    # Cold-key churn in waves, each preceded by a >1s gap and a hot re-touch.
    # /p1spl/ is a 64k zone: each wave overflows it many times over.
    for wave in range(3):
        time.sleep(1.2)
        s, _, _ = fetch(ng.port, hot)    # re-promote
        assert s == 200, f"hot re-touch {hot} -> {s}"
        with _no_origin_delay(origin):
            for i in range(250):
                fetch(ng.port, f"/p1spl/p1-cold-{wave}-{i}")

    # The property under test is non-eviction, so both HIT (still fresh) and
    # STALE (present-but-expired; the many cold fetches + 1.2s sleeps can push
    # total runtime past the 30s valid window) prove the node survived. A
    # broken gate that skipped ALL splices leaves it in probation -> evicted ->
    # the re-fetch is a MISS.
    s, _, h = fetch(ng.port, hot)
    assert s == 200, f"post-churn {hot} -> {s}"
    assert h.get("x-ct-status") in ("HIT", "STALE"), (
        f"hot key evicted despite promotion: X-CT-Status={h.get('x-ct-status')}")


def _s8_scan(ng: Nginx, origin: Origin, prefix: str, tag: str,
             n: int = 400) -> None:
    """Walk n unique keys once each -- a crawler. Every one is a one-hit
    wonder, so under a segmented LRU they all stay in probation and can only
    evict each other."""
    with _no_origin_delay(origin):
        for i in range(n):
            fetch(ng.port, f"{prefix}scan-{tag}-{i}")


def _s8_hot_status(ng: Nginx, origin: Origin, prefix: str, tag: str) -> str:
    """Prime a hot key so it is PROTECTED-eligible, run a scan, then report the
    hot key's status. Promotion needs a SECOND hit, and the P1 coarse gate only
    splices when now - last_access >= 1s, so the two priming hits straddle a
    real 1s boundary. Without that sleep the second hit is swallowed by the
    gate, the node never promotes, and the test would measure nothing."""
    import time
    hot = f"{prefix}hot-{tag}"

    s, _, _ = fetch(ng.port, hot)                 # store (probation)
    assert s == 200, f"prime {hot} -> {s}"
    time.sleep(1.2)
    s, _, h = fetch(ng.port, hot)                 # 1st touch
    assert s == 200, f"touch1 {hot} -> {s}"
    assert h.get("x-ct-status") == "HIT", (
        f"priming touch1 should HIT: {h.get('x-ct-status')}")
    time.sleep(1.2)
    s, _, h = fetch(ng.port, hot)                 # 2nd touch -> PROMOTES
    assert s == 200, f"touch2 {hot} -> {s}"
    assert h.get("x-ct-status") == "HIT", (
        f"priming touch2 should HIT: {h.get('x-ct-status')}")

    _s8_scan(ng, origin, prefix, tag)

    s, _, h = fetch(ng.port, hot)
    assert s == 200, f"post-scan {hot} -> {s}"
    return h.get("x-ct-status", "")


def test_s8_scan_resistant_keeps_hot_key(ng: Nginx, origin: Origin) -> None:
    """S8 test 1 -- THE ACTUAL FIX. With cache_turbo_scan_resistant on, a key
    that was hit twice is PROTECTED, so a crawler walking a large unique
    keyspace through a small zone cannot evict it: every scan key is a one-hit
    wonder that never leaves PROBATION, and evict_one() takes probation tails
    first.

    Positive assertion on $cache_turbo_status (HIT), never header-absence.

    NEGATIVE CONTROL (verified by hand, see the PR body): with evict_one()
    reverted to the flat `ngx_queue_last(&z->sh->lru)` this assertion fails --
    the hot key is evicted by the scan and comes back MISS."""
    st = _s8_hot_status(ng, origin, "/sr/", "on")
    assert st == "HIT", (
        f"S8: scan evicted the protected hot key (X-CT-Status={st}); "
        "promote-on-second-hit or the probation-first victim pick is broken")


def test_s8_default_on_is_scan_resistant(ng: Nginx, origin: Origin) -> None:
    """P3-1 test -- ON BY DEFAULT, and the compiled-in default is genuinely
    scan-resistant, not merely settable.

    Same location shape, same zone size, same traffic, directive ABSENT (the
    `/sroff/` location declares no cache_turbo_scan_resistant at all -- see
    nginx_config.py). Before P3-1 the flat LRU had no notion of protection and
    this fetch MISSed; P3-1 flipped conf.c's merge default from 0 to
    PROTECTED_PCT_DEFAULT (80), so the SAME unmodified config now gets
    segmented LRU and the hot key survives the scan -> HIT.

    This is the on-by-default regression guard: it exercises the
    compiled-in default with NO directive present at all, so it is the one
    test in this file that actually proves the flip landed -- every other S8
    test sets the directive explicitly and would pass unchanged even if the
    merge default had never been touched. If a future edit reverts the
    default to off, this test flips to MISS and fails.

    NEGATIVE CONTROL (verified by hand for this change): reverting
    ngx_http_cache_turbo_conf.c's merge default from
    NGX_HTTP_CACHE_TURBO_PROTECTED_PCT_DEFAULT back to 0 makes this assertion
    fail with X-CT-Status=MISS -- the hot key is evicted by the scan exactly
    as it was pre-P3-1."""
    st = _s8_hot_status(ng, origin, "/sroff/", "off")
    assert st == "HIT", (
        f"S8/P3-1: default (directive absent) is not scan-resistant "
        f"(X-CT-Status={st}, expected HIT). The conf.c merge default for "
        "scan_resistant_pct must be PROTECTED_PCT_DEFAULT, not 0")


def test_s8_explicit_off_restores_flat_lru(ng: Nginx, origin: Origin) -> None:
    """P3-1: `cache_turbo_scan_resistant off` is the migration path back to
    the pre-P3-1 flat LRU for a deployment that relies on the old default.
    Since the compiled-in default flipped to on, explicit `off` must now
    differ from an absent directive (see test_s8_default_on_is_scan_resistant)
    and must still reproduce the original flat-LRU MISS."""
    st = _s8_hot_status(ng, origin, "/srexpoff/", "expoff")
    assert st == "MISS", (
        f"S8: explicit `off` no longer restores the flat LRU "
        f"(X-CT-Status={st}, expected MISS)")


def test_s8_reload_on_to_off_drains_protected(ng: Nginx, origin: Origin) -> None:
    """S8 reload arm -- THE BUG CLASS THE SUITE COULD NOT REACH.

    Every other S8 test starts from a fresh zone, so an entry can only ever be
    PROTECTED under a config that is currently `on`. The interesting state is
    the one that only a reload can produce: a zone whose shared memory SURVIVES
    (init_zone inherits the live `sh`) being handed to a worker whose effective
    protected_pct is now 0. That is how the `on` -> `off` inherited-PROTECTED
    bug reached CI green -- it was unreachable by construction, not merely
    untested. (Found by CodeRabbit on PR #81; see lessons.md.)

    Sequence: promote a hot key to PROTECTED while `on`, reload the SAME zone to
    `off`, then touch the hot key (which must DEMOTE it to probation) and run a
    scan. With `off` genuinely restoring pre-S8 behaviour the scan walks the key
    out of the zone exactly as in test_s8_explicit_off_restores_flat_lru -> MISS.

    NEGATIVE CONTROL (required by TODO, verified by hand -- see the PR body):
    delete the `ctn->seg = ...SEG_PROBATION;` demote in
    ngx_http_cache_turbo_lru_relink() (shm.c, the `protected_pct == 0` arm)
    and this test FAILS by its own assertion with X-CT-Status=HIT: the node
    stays on lru_protected across the reload and the scan cannot evict it.

    Skipped in single-process mode (`master_process off`), which has no master
    and therefore cannot reload at all -- the ASan run uses it.
    """
    if ng.single_process:
        return

    prefix, tag = "/sr/", "reload"
    hot = f"{prefix}hot-{tag}"

    # 1. Promote to PROTECTED while the directive is still `on`. Two touches,
    #    each straddling a real 1s boundary so the P1 coarse gate lets the
    #    splice through (the same priming _s8_hot_status does).
    s, _, _ = fetch(ng.port, hot)
    assert s == 200, f"prime {hot} -> {s}"
    for n in (1, 2):
        time.sleep(1.2)
        s, _, h = fetch(ng.port, hot)
        assert s == 200, f"touch{n} {hot} -> {s}"
        assert h.get("x-ct-status") == "HIT", (
            f"priming touch{n} should HIT: {h.get('x-ct-status')}")

    # 2. Prove the promotion actually took, BEFORE the reload. Without this the
    #    test could pass for the wrong reason: if priming silently failed the
    #    key would never be PROTECTED, the post-reload MISS would be trivially
    #    true, and the test would assert nothing about `off` at all.
    _s8_scan(ng, origin, prefix, f"{tag}-pre")
    s, _, h = fetch(ng.port, hot)
    assert s == 200, f"pre-reload {hot} -> {s}"
    assert h.get("x-ct-status") == "HIT", (
        f"S8 reload: hot key was not PROTECTED before the reload "
        f"(X-CT-Status={h.get('x-ct-status')}); priming is broken, so the "
        "post-reload assertion below would prove nothing")

    try:
        # 3. The real reload: same zone, directive flipped to `off`.
        ng.reload(sr_off=True)

        # 4. Touch the surviving node under the new config. This is the demote:
        #    protected_pct is now 0, so touch_lru must move it back to
        #    probation. Straddle the 1s gate or the splice never runs.
        time.sleep(1.2)
        s, _, h = fetch(ng.port, hot)
        assert s == 200, f"post-reload touch {hot} -> {s}"
        assert h.get("x-ct-status") in ("HIT", "STALE"), (
            f"S8 reload: entry did not survive the reload at all "
            f"(X-CT-Status={h.get('x-ct-status')}); the zone was re-created "
            "rather than inherited, so this test is not measuring the "
            "inherited-state path it exists to cover")

        # 5. Now the scan must be able to evict it, exactly as it does in the
        #    never-was-on case.
        _s8_scan(ng, origin, prefix, f"{tag}-post")
        s, _, h = fetch(ng.port, hot)
        assert s == 200, f"post-scan {hot} -> {s}"
        st = h.get("x-ct-status", "")
        assert st == "MISS", (
            f"S8 reload: `off` did not drain the inherited PROTECTED node "
            f"(X-CT-Status={st}, expected MISS). Turning scan resistance off "
            "must ACTIVELY DEMOTE nodes promoted while it was on, not merely "
            "decline to promote new ones -- the zone outlives the reload")
    finally:
        # Restore `on` for whatever runs next: the conf and the srz zone are
        # shared, and leaving the directive off would silently invert
        # test_s8_scan_resistant_keeps_hot_key if it ran after this one.
        ng.reload(sr_off=False)


def test_s8_scan_still_stores_and_evicts(ng: Nginx, origin: Origin) -> None:
    """S8 test 4 -- the anti-hang / anti-wedge arm at the HTTP level.

    Drive far more unique keys through the scan-resistant zone than it can
    hold, so the protected segment fills, the cap demotes, and eviction must
    keep finding victims on BOTH queues. Every request must still complete with
    a 200: a zone that could not evict would fail stores (or, with the
    evict_one() hazard, wedge the worker holding the mutex and time this out).

    The C-level test pins the spin deterministically with a watchdog; this arm
    proves the same property through the real request path under real slab
    pressure, which is where a both-queues-consistency bug would actually
    surface."""
    with _no_origin_delay(origin):
        for i in range(1500):
            s, _, _ = fetch(ng.port, f"/sr/churn-{i}")
            assert s == 200, (
                f"/sr/churn-{i} returned {s} (store or eviction wedged)")

    # And the zone is still serving: a fresh key stores and then HITs, proving
    # eviction left the structure usable rather than merely not crashing.
    s, _, _ = fetch(ng.port, "/sr/after-churn")
    assert s == 200
    s, _, h = fetch(ng.port, "/sr/after-churn")
    assert s == 200 and h.get("x-ct-status") == "HIT", (
        f"zone unusable after churn: X-CT-Status={h.get('x-ct-status')}")


def test_perf7_zero_copy_serve_under_eviction(ng: Nginx, origin: Origin) -> None:
    """PERF-7: a HIT serves the blob zero-copy DIRECTLY out of the shm slab
    (no per-hit copy into r->pool), holding a refcount on the buffer until the
    response drains. Hammer a working set far larger than the tiny zone in
    parallel so blobs are evicted/refreshed by one worker while other in-flight
    requests are still serving them. If the refcount is wrong (frees a buffer a
    serve still points into, or double-frees), the multi-worker ASan run trips a
    use-after-free / double-free here; the plain run still asserts no 5xx. Every
    request must succeed."""
    import random
    keys = 300                       # > what the 8m tiny zone holds (see R6)
    reqs = 4000
    with _no_origin_delay(origin):
        for i in range(keys):        # prime, forcing continuous eviction
            fetch(ng.port, f"/e/p7-{i}")

    def hit(_: int) -> int:
        # STRESS_TIMEOUT, not the default: 4000 requests across 48 threads means
        # a descheduled worker can exceed the plain ceiling on a loaded runner
        # while the server is healthy. The assertion here is "HTTP 200", not
        # "answered within 5s".
        return fetch(ng.port, f"/e/p7-{random.randint(0, keys - 1)}",
                     timeout=STRESS_TIMEOUT)[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        codes = list(pool.map(hit, range(reqs)))
    bad = sorted({c for c in codes if c != 200})
    assert not bad, f"non-200 under serve/eviction churn: {bad}"


def test_shm_refresh_under_pressure(ng: Nginx) -> None:
    """R6b: refresh-store races with eviction under concurrency. The /shmref/
    location uses a tiny zone (8m) with a 1s fresh window + aggressive beta +
    background_update, so a working set far larger than the zone is
    CONTINUOUSLY going stale and refreshing (SWR store back into the shm slab)
    while OTHER entries are being evicted to make room. This overlaps the
    slab alloc/free/evict path with the refresh-store path -- the combination
    that neither the eviction-only test (/e/, valid 30s, never stale) nor the
    serve-under-eviction test (PERF-7, valid 30s, never refreshes) exercises.

    The high-value assertion is delivered by the sanitizer CI run (the asan job
    runs the full suite): a UAF / double-free / heap-overflow in store-under-
    eviction trips ASan/UBSan and aborts the worker, which this test observes as
    a 5xx or a dead server. The plain run asserts liveness + no corruption.

    NOT timing-fragile: it does not assert an exact regeneration count (the
    dice is ngx_time()-driven at 1s granularity and per-worker, so an exact
    count would flake under slow/sanitized runs). It asserts (a) every request
    succeeds, (b) the server is still alive and serving afterwards, and (c) the
    refresh machinery actually engaged at least once (refreshes counter > 0),
    so a run where nothing ever went stale -- which would silently cover
    nothing -- fails loudly instead of passing vacuously."""
    import json
    import random

    # A small HOT set stays resident in the zone across the 1s fresh window, so a
    # re-request after expiry lands on a stale-but-present entry and drives the
    # refresh-store path (which increments `refreshes` only for a stale HIT that
    # wins the dice -- an entry EVICTED before re-hit never refreshes, so a large
    # working set alone covers nothing). Interleaved COLD keys create the
    # concurrent slab eviction pressure, so refresh-store races with eviction --
    # the combination /e/ (never stale) and PERF-7 (never refreshes) miss.
    # Hot set is re-touched every wave so it stays MRU and survives eviction (it
    # must persist to go stale and drive refresh). The larger cold set overflows
    # the zone's ~key capacity and is evicted continuously, so slab evict runs
    # concurrently with the hot set's refresh-store. (A 16m zone holds a few
    # hundred of these small entries; R6 shows 8m evicting at ~200 keys, so cold
    # is sized well past that to guarantee churn without touching the MRU hot set.)
    hot = 40
    cold = 800                       # >> zone capacity -> continuous eviction
    reqs = 4000

    # refreshes counter baseline. Read the shmref zone's OWN admin endpoint --
    # /_cache is bound to zone "main" (cache_turbo_admin main), so it would
    # report main's counters, never shmref's, and the refresh assertion below
    # would read 0 forever regardless of what the module did.
    base = json.loads(fetch(ng.port, "/_cache_shmref")[1]).get("refreshes", 0)

    for i in range(hot):             # prime the hot set (must survive to go stale)
        s, _, _ = fetch(ng.port, f"/shmref/hot-{i}")
        assert s == 200, f"/shmref/hot-{i} prime returned {s}"

    # Sleep past fresh_until AND past the ngx_time() one-second-granularity dead
    # zone. The refresh dice threshold is elapsed/window * beta with elapsed in
    # whole seconds; at elapsed == 0 (the first ~1s after fresh_until) it is 0 and
    # the dice CANNOT fire whatever beta is (documented on test_lock_redis_outage
    # and the /atch/ churn test, which sleeps 2.7). fresh window is 1s; sleeping
    # 2.2s puts the hot set >= ~1.2s into the stale window, so elapsed >= 1s for
    # the entire hammer below and the dice fires from its first request.
    time.sleep(2.2)

    def hit(n: int) -> int:
        # ~70% hot (stale -> refresh), ~30% cold (fresh miss -> eviction churn),
        # so the refresh-store path and the slab evict path run concurrently.
        if n % 10 < 7:
            uri = f"/shmref/hot-{random.randint(0, hot - 1)}"
        else:
            uri = f"/shmref/cold-{random.randint(0, cold - 1)}"
        # STRESS_TIMEOUT, not the default -- see test_perf7_zero_copy_serve_
        # under_eviction. A slow read here is 48-thread scheduling contention,
        # not the module; the assertions are liveness + refreshes > base.
        return fetch(ng.port, uri, timeout=STRESS_TIMEOUT)[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        codes = list(pool.map(hit, range(reqs)))
    bad = sorted({c for c in codes if c != 200})
    assert not bad, f"non-200 under refresh/eviction churn: {bad}"

    # Server still alive and serving (an ASan abort in a worker would show here).
    s, body, _ = fetch(ng.port, "/_cache_shmref")
    assert s == 200, f"admin stats unreachable after churn: {s}"
    refreshes = json.loads(body).get("refreshes", 0)
    assert refreshes > base, \
        f"refresh path never engaged (refreshes {base} -> {refreshes}); " \
        "test covered no refresh-under-pressure"


def test_concurrent_hits_no_deadlock(ng: Nginx) -> None:
    """R1: many parallel HITs on one key do not serialise/deadlock."""
    fetch(ng.port, "/conc/item")                   # prime
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        results = list(pool.map(lambda _: fetch(ng.port, "/conc/item"),
                                range(500)))
    elapsed = time.time() - start
    assert all(r[0] == 200 for r in results), "some concurrent HITs failed"
    states = collections.Counter(r[2].get("x-cache") for r in results)
    assert states == {"HIT": len(results)}, \
        f"some concurrent reads were not HITs: {dict(states)}"
    # 500 cached HITs should be fast; serialising under a held lock would blow
    # this. Native stays at 10s and single-process ASan at 20s. Four-worker ASan
    # also pays instrumented process scheduling on a shared runner: run
    # 33341207046 completed all 500 HITs without a sanitizer finding in 55.1s.
    # Keep that topology's wall-clock guard for a real hang, but do not treat
    # host contention as a module lock stall (FLAKE-ASAN-TIMING-BAND).
    if "ASAN_OPTIONS" in os.environ and not ng.single_process:
        budget = 90
    else:
        budget = 10 * sanitizer_time_scale()
    assert elapsed < budget, \
        f"concurrent HITs took {elapsed:.1f}s (possible lock stall, budget {budget:.1f}s)"


def test_admin_stats(ng: Nginx) -> None:
    """GET /_cache returns JSON counters that reflect observed traffic."""
    import json
    fetch(ng.port, "/c/stat1")           # miss
    fetch(ng.port, "/c/stat1")           # hit
    s, b, h = fetch(ng.port, "/_cache")
    assert s == 200, f"admin stats status {s}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    data = json.loads(b)
    for field in ("hits", "misses", "stale_serves", "refreshes", "evictions"):
        assert field in data, f"stats missing {field}: {data}"
    assert data["hits"] >= 1 and data["misses"] >= 1, f"counters look wrong: {data}"


def test_admin_prometheus(ng: Nginx) -> None:
    """GET /_cache?format=prometheus renders the Prometheus text exposition
    format: right content-type, HELP/TYPE lines, zone-labelled samples."""
    import re
    fetch(ng.port, "/c/prom1")           # miss
    fetch(ng.port, "/c/prom1")           # hit -> hits_total >= 1
    s, b, h = fetch(ng.port, "/_cache?format=prometheus")
    assert s == 200, f"metrics status {s}"
    ct = h.get("content-type", "")
    assert "text/plain" in ct and "0.0.4" in ct, f"bad content-type: {ct}"
    for line in ("# TYPE cache_turbo_hits_total counter",
                 "# TYPE cache_turbo_misses_total counter",
                 "# TYPE cache_turbo_stale_serves_total counter",
                 "# TYPE cache_turbo_refreshes_total counter",
                 "# TYPE cache_turbo_evictions_total counter",
                 "# TYPE cache_turbo_l2_hits_total counter",
                 "# TYPE cache_turbo_l2_misses_total counter",
                 "# TYPE cache_turbo_lock_waits_total counter",
                 "# TYPE cache_turbo_min_uses_skips_total counter",
                 "# TYPE cache_turbo_l2_neg_skips_total counter",
                 "# TYPE cache_turbo_bypasses_total counter",
                 "# TYPE cache_turbo_regen_cost_ms gauge",
                 "# TYPE cache_turbo_autotuned_beta gauge"):
        assert line in b, f"metrics missing line: {line!r}"
    m = re.search(r'cache_turbo_hits_total\{zone="main"\} (\d+)', b)
    assert m, f"no zone-labelled hits sample:\n{b[:300]}"
    assert int(m.group(1)) >= 1, "hits_total should be >= 1"


def test_admin_unsupported_method_405(ng: Nginx) -> None:
    """ADMIN-AUTOTUNE-SAFE-METHOD: verbs outside stats/purge/warm contract are
    rejected with 405 and an Allow header naming the supported admin methods."""
    s, _b, h = fetch(ng.port, "/_cache", method="PATCH")
    assert s == 405, f"unsupported method status {s}"
    assert h.get("allow") == "GET, HEAD, POST, PUT, DELETE", \
        f"bad Allow header: {h}"


def test_admin_purge_key(ng: Nginx) -> None:
    """POST /_cache?key=<uri> drops that entry; next read is a MISS again."""
    import json
    fetch(ng.port, "/c/purgeme")                       # miss -> cached
    _, _, h = fetch(ng.port, "/c/purgeme")
    assert h.get("x-cache") == "HIT", "should be cached before purge"
    # key is the cache_turbo_key for this location, which is $uri
    s, b, _ = fetch(ng.port, "/_cache?key=/c/purgeme", method="POST")
    assert s == 200, f"purge status {s}"
    assert json.loads(b)["purged"] == 1, f"purge count: {b}"
    _, _, h2 = fetch(ng.port, "/c/purgeme")
    assert "x-cache" not in h2, "entry should be gone after purge (a MISS)"


def _purge_guide_blocks() -> tuple[str, str]:
    """The PURGE rewrite and the PURGE allow rule as the WordPress-plugin guides
    print them; all four must print the same text."""
    import re

    docs = pathlib.Path(__file__).resolve().parents[3] / "docs"
    found = set()
    for guide in ("hummingbird", "w3-total-cache", "wp-fastest-cache",
                  "wp-rocket"):
        text = (docs / f"{guide}.md").read_text(encoding="utf-8")
        rewrite = re.search(
            r"if \(\$request_method = PURGE\) \{[^}]*\}", text)
        allow = re.search(
            r"cache_turbo_purge +on;\s+limit_except [^{]*\{[^}]*\}", text)
        assert rewrite and allow, f"{guide}: PURGE config block is missing"
        assert "?key=' . rawurlencode" not in text, f"{guide}: encoded key="
        found.add((rewrite.group(0), allow.group(0)))
    assert len(found) == 1, f"guides differ: {found}"
    return found.pop()


def test_admin_purge_guide_recipe(ng: Nginx, origin: Origin) -> None:
    """A percent-encoded ?key= purges nothing; PURGE of the page's own URL,
    with the server configured as the guides print it, purges it."""
    import subprocess
    import tempfile
    import urllib.parse

    rewrite, allow = _purge_guide_blocks()
    load = f"load_module {ng.module};\n" if ng.module else ""
    with tempfile.TemporaryDirectory(prefix="admin-purge-guide-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        (root / "logs").mkdir()
        (root / "www").mkdir(mode=0o755)
        (root / "www" / "index.php").write_text("x")
        port = ng.port + PORT_OFFSETS["admin_authn"]
        marker = root.name
        (root / "nginx.conf").write_text(
            f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
            f"error_log {root}/error.log notice;\nevents {{}}\n"
            "http { access_log off; cache_turbo_zone name=g 4m; "
            f"server {{ listen 127.0.0.1:{port}; root {root}/www; "
            f"index index.php; {rewrite}\n"
            "location / { try_files $uri $uri/ /index.php?$args; }\n"
            "location ~ \\.php$ { cache_turbo g; "
            "cache_turbo_key $host$request_uri; cache_turbo_valid 60s; "
            f"{allow}\n"
            f"proxy_pass http://127.0.0.1:{ng.origin_port}; }}\n"
            f"location = /_cache {{ add_header X-Guide {marker} always; "
            "cache_turbo_admin g; } } }\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c",
                               str(root / "nginx.conf")]
        with (root / "output.log").open("w") as output:
            process = spawn_group(command, stdout=output,
                                  stderr=subprocess.STDOUT,
                                  env=ng.server_env())
        try:
            for _ in range(100):
                try:
                    _, _, probe = fetch(port, "/_cache")
                except OSError:
                    time.sleep(0.05)
                    continue
                assert probe.get("x-guide") == marker, probe
                break
            else:
                raise AssertionError("purge-guide nginx did not start")

            def state(uri: str) -> str | None:
                s, _, h = fetch(port, uri)
                assert s == 200, f"GET {uri}: {s}"
                return h.get("x-cache")

            def purged(uri: str, method: str) -> int:
                s, b, _ = fetch(port, uri, method=method)
                assert s == 200, f"{method} {uri}: {s} {b}"
                return json.loads(b)["purged"]

            # plain, percent escapes, & and =, space and +, the front page
            for uri in ("/blog/p/", "/c%23/a%2520b/", "/?p=7&x=1%262",
                        "/a%20b/?s=a+b%20c", "/"):
                state(uri)
                assert state(uri) == "HIT", f"{uri}: not stored"
                key = urllib.parse.quote(f"127.0.0.1{uri}", safe="-_.~")
                assert purged(f"/_cache?key={key}", "POST") == 0, uri
                assert state(uri) == "HIT", f"{uri}: encoded key= purged"
                assert purged(uri, "PURGE") == 1, f"{uri}: PURGE"
                assert state(uri) is None, f"{uri}: still cached after PURGE"

            conn = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=HTTP_TIMEOUT,
                source_address=("127.0.0.2", 0))
            try:
                state("/")
                conn.request("PURGE", "/", headers={
                    "Host": f"127.0.0.1:{port}"})
                reply = conn.getresponse()
                reply.read()
                assert reply.status == 403, f"remote PURGE: {reply.status}"
            finally:
                conn.close()
            assert state("/") == "HIT", "a remote PURGE removed the page"
        finally:
            process.terminate()
            try:
                rc = wait_sweep_group(process, 30)
            except subprocess.TimeoutExpired:
                kill_group(process)
                process.wait()
                raise
            if rc != 0:
                # A refused directive can stop nginx before error.log exists.
                raise AssertionError(f"purge-guide nginx exited {rc}: " + "".join(
                    p.read_text(errors="replace")
                    for p in (root / "output.log", root / "error.log")
                    if p.exists()))


def _keyl2_diagnostics(root: pathlib.Path) -> str:
    """The end of each place a private nginx leaves text: its output, its
    error.log (where nginx redirects fd 2) and the sanitizer reports."""
    parts = []
    for path in [root / "output.log", root / "error.log",
                 *sorted(root.glob("asan-report.*"))]:
        if path.exists():
            text = path.read_text(errors="replace")
            if text:
                parts.append(f"--- {path.name} ---\n{text[-4000:]}")
    return "\n".join(parts)


def _keyl2_h2_port(ng: Nginx) -> int:
    return ng.port + PORT_OFFSETS["admin_keyl2_h2"]


def _keyl2_assert_reports(root: pathlib.Path) -> None:
    """Fail on a runtime checker report, whatever the master's exit status:
    a worker's report does not change it."""
    for path in [root / "output.log", root / "error.log",
                 *sorted(root.glob("asan-report.*"))]:
        if path.exists():
            assert_no_sanitizer_markers(path.read_text(errors="replace"))


@contextlib.contextmanager
def _keyl2_server(ng: Nginx, directive: str, l2_port: int,
                  prefix: str, opts: str = "", timeout: str = "250ms",
                  backoff_all: str = "0", lock: str = "off"
                  ) -> collections.abc.Iterator[tuple[int, pathlib.Path]]:
    """Private one-worker nginx with one zone, a location cached through the L2
    at l2_port (/c/), an auto-Vary one (/v/), both accepting PURGE, one without
    L2 (/n/) and admin locations whose L2 is that of /c/, absent, unreachable
    at launch (broadcast peer: connect() fails synchronously) or refused with a
    long connect_backoff. `opts` adds L2 options to the l2_port locations.
    Yields the HTTP/1 port and the prefix directory (error.log, access.log);
    HTTP/2 is on _keyl2_h2_port()."""
    import subprocess
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    with tempfile.TemporaryDirectory(prefix="admin-keyl2-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        (root / "logs").mkdir()
        port = ng.port + PORT_OFFSETS["admin_authn"]
        marker = root.name
        # two listeners, as in AbortNode: on nginx 1.22.1 a `listen ... http2`
        # port stops speaking HTTP/1
        style = http2_style(str(ng.binary))
        h2_port = _keyl2_h2_port(ng)
        h2 = ""
        if style == "listen":
            h2 = f"listen 127.0.0.1:{h2_port} http2; "
        elif style == "on":
            h2 = f"listen 127.0.0.1:{h2_port}; http2 on; "

        def l2(host: str, peer: int, backoff: str = "0",
               extra: str = "") -> str:
            return (f"{directive} {host}:{peer} prefix={prefix} "
                    f"timeout={timeout} connect_backoff={backoff} {extra}; ")

        near = l2("127.0.0.1", l2_port, backoff_all, opts)

        cached = ("cache_turbo k; cache_turbo_key $uri; "
                  f"cache_turbo_valid 60s; cache_turbo_lock {lock}; "
                  f"proxy_pass http://127.0.0.1:{ng.origin_port}/; ")
        admins = {
            "ok": near,
            "nol2": "",
            "unsent": l2("127.255.255.255",
                         ng.port + PORT_OFFSETS["l2_launch_fail_peer"]),
            "backoff": l2("127.0.0.1", ng.port + PORT_OFFSETS["redis_dead"],
                          "60s"),
        }
        locations = "".join(
            f"location = /_{name} {{ add_header X-Keyl2 {marker} always; "
            f"cache_turbo_admin k; {conf}}} "
            for name, conf in admins.items())
        (root / "nginx.conf").write_text(
            f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
            f"error_log {root}/error.log notice;\n"
            "events {}\nhttp { log_format st '$request_method $uri $status $http_x_mark'; "
            f"access_log {root}/access.log st; cache_turbo_zone name=k 4m; "
            f"server {{ listen 127.0.0.1:{port}; {h2}{locations}"
            f"location /c/ {{ cache_turbo_auto_vary off; "
            f"cache_turbo_purge on; {cached}{near}}} "
            "location /v/ { cache_turbo_auto_vary on; cache_turbo_purge on; "
            f"{cached.replace('$uri', '$request_uri')}{near}}} "
            f"location /n/ {{ cache_turbo_auto_vary off; {cached}}} }} }}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c",
                               str(root / "nginx.conf")]
        env = ng.server_env()
        # the last log_path wins: keep this server's reports in its own prefix
        opts = env["ASAN_OPTIONS"]
        env["ASAN_OPTIONS"] = f"{opts}:log_path={root}/asan-report"
        with (root / "output.log").open("w") as output:
            process = spawn_group(command, stdout=output,
                                  stderr=subprocess.STDOUT, env=env)
        try:
            for _ in range(100):
                try:
                    _, _, probe = fetch(port, "/_nol2")
                except OSError:
                    time.sleep(0.05)
                    continue
                assert process.poll() is None, \
                    f"isolated keyl2 nginx exited early rc={process.returncode}"
                if probe.get("x-keyl2") == marker:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("isolated keyl2 nginx did not start")
            if style:
                wait_port(h2_port)
            yield port, root
        finally:
            process.terminate()
            try:
                rc = wait_sweep_group(process, 30)
            except subprocess.TimeoutExpired:
                kill_group(process)
                process.wait()
                raise
            assert rc == 0, (f"isolated keyl2 nginx exit rc={rc}\n"
                             f"{_keyl2_diagnostics(root)}")
            _keyl2_assert_reports(root)
            # a crashed worker leaves the master's exit status clean
            errors = (root / "error.log").read_text(errors="replace")
            assert "[alert]" not in errors, errors


def _keyl2_check(ng: Nginx, origin: Origin, directive: str, l2_port: int,
                 prefix: str,
                 in_l2: collections.abc.Callable[[str], bool]) -> None:
    """?key= answers 503 when the L2 delete was not sent (L1 still dropped),
    and 200 as before with a healthy L2 or none."""
    error = '{"error":"l2 delete not sent","complete":false}\n'
    tag = f"kl{time.time_ns()}"

    def key(uri: str) -> str:
        return l2_key(uri, prefix)

    def prime(port: int, uri: str) -> None:
        fetch(port, uri)
        _, _, h = fetch(port, uri)
        assert h.get("x-cache") == "HIT", f"{uri} not cached: {h}"
        if uri.startswith("/c/"):
            stored = key(uri)
            assert wait_for(lambda: in_l2(stored)), f"{uri} not in L2"

    def purge(port: int, admin: str, uri: str) -> tuple[int, str, dict]:
        return fetch(port, f"/_{admin}?key={uri}", method="POST")

    with _keyl2_server(ng, directive, l2_port, prefix) as (port, _):
        # healthy L2 and no L2: the reply is unchanged, L2 copy removed
        for admin in ("ok", "nol2"):
            uri = f"/n/{tag}-{admin}"
            prime(port, uri)
            s, b, _ = purge(port, admin, uri)
            assert (s, b) == (200, '{"purged":1}\n'), (admin, s, b)

        # the refused connect itself is asynchronous; the backoff it arms is
        # what later deletes see
        assert wait_for(
            lambda: purge(port, "backoff", f"/n/{tag}-arm")[0] == 503), \
            "?key= never answered 503 inside the L2 connect backoff"

        for admin in ("unsent", "backoff"):
            uri = f"/n/{tag}-l1-{admin}"
            prime(port, uri)
            before = origin.hits_for(uri[2:])
            s, b, h = purge(port, admin, uri)
            assert (s, b) == (503, error), (admin, s, b)
            assert h.get("content-type") == "application/json", h
            fetch(port, uri)
            assert origin.hits_for(uri[2:]) == before + 1, \
                f"{admin}: a failed L2 delete must still drop the L1 entry"

            # the L2 copy survives and refills, which is why it is a 503
            uri = f"/c/{tag}-l2-{admin}"
            prime(port, uri)
            before = origin.hits_for(uri[2:])
            s, b, _ = purge(port, admin, uri)
            assert (s, b) == (503, error), (admin, s, b)
            assert in_l2(key(uri)), f"{admin}: L2 copy should be untouched"
            fetch(port, uri)
            assert origin.hits_for(uri[2:]) == before, \
                f"{admin}: expected the refill from L2"

            # the retry against a healthy L2 removes it
            s, _, _ = purge(port, "ok", uri)
            assert s == 200, (admin, s)
            gone = key(uri)
            assert wait_for(lambda k=gone: not in_l2(k)), "retry left L2 copy"
            fetch(port, uri)
            assert origin.hits_for(uri[2:]) == before + 1, \
                f"{admin}: retry did not purge"


def test_admin_purge_key_l2_failure_redis(ng: Nginx, origin: Origin,
                                          redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL, Redis L2."""
    _keyl2_check(ng, origin, "cache_turbo_redis", redis.port, "ctkeyl2:",
                 lambda k: redis.cli("EXISTS", k) == "1")


def test_admin_purge_key_l2_failure_memcached(ng: Nginx, origin: Origin,
                                              mc: MemcachedServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL, memcached L2."""
    _keyl2_check(ng, origin, "cache_turbo_memcached", mc.port, "ctkeyl2m:",
                 lambda k: mc.get(k) is not None)


def _admin_table_h2(h2_port: int, path: str, method: str,
                    origin_value: str) -> tuple[int, bytes]:
    """One h2c request with an Origin header and :authority host:port."""
    client = H2Client(h2_port)
    try:
        name = b"origin"
        value = origin_value.encode()
        block = (H2_METHOD[method] + b"\x86"
                 + _hpack_literal(4, path.encode())
                 + _hpack_literal(1, f"127.0.0.1:{h2_port}".encode())
                 + b"\x00" + bytes([len(name)]) + name
                 + bytes([len(value)]) + value)
        client.sock.sendall(_h2_frame(
            H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1, block))
        return client.read_response()
    finally:
        client.close()


class _AdminTable:
    """Collect one failure per reply-table line, so each can fail alone."""

    def __init__(self) -> None:
        self.failures: list[str] = []

    def line(self, name: str, port: int, path: str, status: int,
             want: dict | str | None = None, method: str = "POST",
             headers: dict | None = None) -> None:
        """One request. `want` is the whole body (str) or fields it must
        hold (dict). Every reply must carry Cache-Control: no-store."""
        try:
            s, b, h = fetch_raw(port, path, method=method, headers=headers)
            ok = s == status and h.get("cache-control") == "no-store"
            if isinstance(want, str):
                ok = ok and b == want
            elif want is not None:
                got = json.loads(b)
                ok = ok and all(k in got and got[k] == v
                                for k, v in want.items())
            detail = (s, b, h.get("cache-control"))
        except (OSError, ValueError) as exc:
            ok, detail = False, repr(exc)
        self.check(name, ok, detail)

    def check(self, name: str, ok: bool, detail: object = "") -> None:
        if not ok:
            self.failures.append(f"{name}: {detail!r}")

    def done(self) -> None:
        assert not self.failures, "\n".join(self.failures)


def test_admin_reply_table(ng: Nginx, origin: Origin,
                           redis: RedisServer) -> None:
    """One line per admin and PURGE verb and outcome: status, body shape,
    Cache-Control: no-store and the refusal of other websites' requests."""
    t = _AdminTable()
    tag = f"tbl{time.time_ns()}"
    refused = {"error": "cross-site request refused", "complete": False}
    with _keyl2_server(ng, "cache_turbo_redis", redis.port,
                       f"cttbl{time.time_ns()}:") as (port, _):
        here = f"http://127.0.0.1:{port}"
        kept = f"/c/{tag}-kept"
        _keyl2_prime(port, kept)
        foreign = {
            "fetch-cross": {"Sec-Fetch-Site": "cross-site"},
            "fetch-same-site": {"Sec-Fetch-Site": "same-site"},
            "origin-other": {"Origin": "http://evil.example"},
            "origin-null": {"Origin": "null"},
            "origin-port": {"Origin": "http://127.0.0.1:1"},
            "forwarded-host": {"Origin": "http://evil.example",
                               "X-Forwarded-Host": "evil.example"},
        }
        for label, headers in foreign.items():
            for method, path in (("POST", f"/_ok?key={kept}"),
                                 ("PUT", "/_ok?all=1"),
                                 ("DELETE", f"/_ok?key={kept}"),
                                 ("PURGE", kept)):
                t.line(f"refused {label} {method}", port, path, 403, refused,
                       method=method, headers=headers)
        _, _, h = fetch(port, kept)
        t.check("refused requests leave the entry", h.get("x-cache") == "HIT",
                h)

        allowed = {
            "no header": {},
            "same origin": {"Origin": here},
            "scheme case": {"Origin": "HTTP://127.0.0.1:%d" % port},
            "host case": {"Host": "Example.COM",
                          "Origin": "http://example.com"},
            "default port 80": {"Host": "example.com:80",
                                "Origin": "http://example.com"},
            "default port 443": {"Host": "example.com",
                                 "Origin": "https://example.com:443"},
            "fetch same-origin": {"Sec-Fetch-Site": "same-origin"},
            "fetch none": {"Sec-Fetch-Site": "none"},
            "forwarded-host ignored": {"Origin": here,
                                       "X-Forwarded-Host": "evil.example"},
        }
        for label, headers in allowed.items():
            t.line(f"allowed {label}", port, f"/_ok?key=/n/{tag}-none", 200,
                   '{"purged":0}\n', headers=headers)
        t.line("allowed same origin PURGE", port, kept, 200,
               method="PURGE", headers={"Origin": here})

        t.line("stats", port, "/_ok", 200, method="GET")
        t.line("bad format", port, "/_ok?format=xml", 400,
               {"complete": False}, method="GET")
        t.line("method not allowed", port, "/_ok", 405, method="PATCH")
        t.line("no argument", port, "/_ok?nothing=1", 400,
               {"complete": False})
        t.line("empty key", port, "/_ok?key=", 400,
               {"error": "invalid key: empty", "complete": False})
        t.line("empty url", port, "/_ok?url=", 400,
               {"error": "invalid url: empty", "complete": False})
        t.line("empty url_file", port, "/_ok?url_file=", 400,
               {"error": "invalid url_file: empty", "complete": False})
        t.line("empty tag", port, "/_ok?tag=", 400, {"complete": False})
        t.line("key L2 not sent", port, f"/_unsent?key=/c/{tag}-x", 503,
               {"error": "l2 delete not sent", "complete": False})
        t.line("tag L2 down", port, f"/_unsent?tag={tag}", 503,
               {"purged": 0, "l2": "unavailable", "complete": False})
        t.line("all L2 down", port, "/_unsent?all=1", 503,
               {"l2": "unavailable", "error": "l2 unavailable",
                "complete": False})
        t.line("tag without L2", port, f"/_nol2?tag={tag}", 400,
               {"complete": False})

        # PURGE with auto-Vary counts the base entry it dropped
        base = f"/v/{tag}-base"
        _keyl2_prime(port, base)
        t.line("auto-vary PURGE counts base", port, base, 200,
               '{"purged":1}\n', method="PURGE")

        if http2_style(str(ng.binary)):
            h2_port = _keyl2_h2_port(ng)
            path = f"/_ok?key=/n/{tag}-none"
            got = _admin_table_h2(h2_port, path, "POST",
                                  f"http://127.0.0.1:{h2_port}")
            t.check("h2 same origin", got == (200, b'{"purged":0}\n'), got)
            _, body = _admin_table_h2(h2_port, path, "POST",
                                      "http://127.0.0.1")
            t.check("h2 other port", b"cross-site request refused" in body,
                    body)

    # warm: cut at warm_max and unusable entries are reported
    wc = f"/_cache_wc?url=/{tag}-a"
    t.line("warm done", ng.port, wc, 200, '{"warmed":1}\n')
    t.line("warm cut", ng.port,
           f"{wc}1,/{tag}-b,/{tag}-c,/{tag}-d", 200,
           {"warmed": 3, "skipped": 0, "truncated": True, "complete": False})
    t.line("warm skipped", ng.port, f"{wc}2,relative", 200,
           {"warmed": 1, "skipped": 1, "truncated": False,
            "complete": False})
    t.done()


def test_admin_reply_table_memcached(ng: Nginx, origin: Origin,
                                     mc: MemcachedServer) -> None:
    """?all=1 and ?tag= on an L2 that cannot list its keys."""
    t = _AdminTable()
    with _keyl2_server(ng, "cache_turbo_memcached", mc.port,
                       f"cttblm{time.time_ns()}:") as (port, _):
        uri = f"/c/tblm{time.time_ns()}"
        _keyl2_prime(port, uri)
        t.line("memcached tag", port, "/_ok?tag=x", 400, {"complete": False})
        t.line("memcached all", port, "/_ok?all=1", 200,
               {"l2": "unsupported", "complete": False})
    t.done()


_L2_FAILED = '{"error":"l2 delete failed","complete":false}\n'
_L2_NOT_SENT = '{"error":"l2 delete not sent","complete":false}\n'
_EN = {"Accept-Language": "en"}
_FR = {"Accept-Language": "fr"}


def _keyl2_prime(port: int, uri: str,
                 headers: dict | None = None) -> None:
    fetch(port, uri, headers=headers)
    _, _, h = fetch(port, uri, headers=headers)
    assert h.get("x-cache") == "HIT", f"{uri} not cached: {h}"


def _keyl2_variants(port: int, uri: str) -> None:
    """Cache two language variants of an auto-Vary URI."""
    for lang in (_EN, _FR):
        _keyl2_prime(port, uri, lang)


def _keyl2_missed(port: int, origin: Origin, uri: str, needle: str,
                  headers: dict | None = None) -> bool:
    """True when a GET of uri reaches the origin."""
    before = origin.hits_for(needle)
    fetch(port, uri, headers=headers)
    return origin.hits_for(needle) == before + 1


def _keyl2_purge(port: int, uri: str) -> tuple[int, str]:
    s, b, h = fetch_raw(port, uri, method="PURGE")
    assert h.get("cache-control") == "no-store", (s, b, h)
    return s, b


def _keyl2_key(port: int, uri: str) -> tuple[int, str]:
    s, b, h = fetch(port, f"/_ok?key={uri}", method="POST")
    assert h.get("cache-control") == "no-store", (s, b, h)
    return s, b


def _keyl2_incomplete(reply: tuple[int, str]) -> None:
    s, b = reply
    assert s == 500 and '"l2":"incomplete"' in b and '"purged":' in b, reply


def test_purge_l2_refused_redis(ng: Nginx, origin: Origin,
                                redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: Redis refuses the delete (ACL without DEL),
    a read-only replica, or the AUTH or SELECT before it: 503 "l2 delete failed"
    from PURGE and ?key=, L1 purged, the L2 copy still there. An auto-Vary PURGE
    whose variant walk completes or whose first SSCAN fails says
    "l2":"incomplete". The same node answers 200 once writes are allowed,
    with and without keepalive."""
    pfx, user = "ctref:", "ctnodel"
    tag = f"rf{time.time_ns()}"
    creds = f"db=3 user={user} password=aclpw"

    def acl(*rules: str) -> None:
        redis.cli("ACL", "SETUSER", user, "reset", "on", ">aclpw", "~*",
                  "+@all", *rules)

    def read_only(on: bool) -> None:
        # Match the whole-zone replica fixture: retain keys and refuse writes.
        if on:
            redis.cli("REPLICAOF", "127.0.0.1",
                      str(ng.port + PORT_OFFSETS["redis_dead"]))
        else:
            redis.cli("REPLICAOF", "NO", "ONE")

    def in_l2(uri: str) -> bool:
        return redis.cli("-n", "3", "EXISTS", l2_key(uri, pfx)) == "1"

    def stored_keys() -> set[str]:
        return set(redis.cli("-n", "3", "--scan",
                             "--pattern", pfx + "*").splitlines())

    def stored(port: int, uri: str) -> None:
        _keyl2_prime(port, uri)
        assert wait_for(lambda: in_l2(uri)), f"{uri} not in L2"

    def refused(port: int, label: str, rules: tuple[str, ...],
                *, readonly: bool = False) -> None:
        for route, purge in (("p", _keyl2_purge), ("k", _keyl2_key)):
            uri = f"/c/{tag}-{label}-{route}"
            acl()
            stored(port, uri)
            acl(*rules)
            if readonly:
                read_only(True)
            try:
                got = purge(port, uri)
            finally:
                if readonly:
                    read_only(False)
            assert got == (503, _L2_FAILED), (label, route, got)
            assert in_l2(uri), f"{label}/{route}: L2 copy should be untouched"
            # L1 is gone: the refill from L2 is not a memory HIT of the old
            # node, so prove it by removing the L2 copy first
            redis.cli("-n", "3", "DEL", l2_key(uri, pfx))
            acl()
            assert _keyl2_missed(port, origin, uri, uri[2:]), \
                f"{label}/{route}: L1 entry survived the failed purge"
            stored(port, uri)
            got = purge(port, uri)
            assert got == (200, '{"purged":1}\n'), (label, route, got)
            assert not in_l2(uri), f"{label}/{route}: 200 but L2 copy left"

    try:
        for keepalive in ("", " keepalive=4 keepalive_timeout=30s"):
            label = "pooled" if keepalive else "single"
            acl()
            with _keyl2_server(ng, "cache_turbo_redis", redis.port, pfx,
                               opts=creds + keepalive) as (port, _):
                refused(port, f"{label}-del", ("-del",))
                refused(port, f"{label}-readonly", (), readonly=True)
                if not keepalive:
                    # without a pool every delete logs in again
                    refused(port, "auth", ("off",))
                    refused(port, "select", ("-select",))
                else:
                    # one connection carries refused and accepted deletes
                    acl()
                    warm = f"/c/{tag}-warm"
                    stored(port, warm)
                    conns = _redis_conns_received(redis)
                    for i in range(3):
                        acl("-del")
                        got = _keyl2_key(port, warm)
                        assert got == (503, _L2_FAILED), (i, got)
                        acl()
                        got = _keyl2_key(port, warm)
                        assert got[0] == 200, (i, got)
                    opened = _redis_conns_received(redis) - conns
                    # one for the counting redis-cli call plus one per
                    # SETUSER call; nginx adds none
                    assert opened <= 7, f"pooled purges opened {opened} conns"

                # auto-Vary: the walk runs although the base delete failed
                uri = f"/v/{tag}-{label}?v=al"
                needle = f"{tag}-{label}?v=al"
                acl()
                _keyl2_variants(port, uri)
                acl("-del")
                _keyl2_incomplete(_keyl2_purge(port, uri))
                acl()
                for lang in (_EN, _FR):
                    assert _keyl2_missed(port, origin, uri, needle, lang), \
                        f"{label}: variant {lang} survived the failed purge"
                _keyl2_variants(port, uri)
                got = _keyl2_purge(port, uri)
                assert got[0] == 200, (label, got)

                # Both commands are refused, rather than a lost connection or
                # a successful walk following a failed base delete.
                uri = f"/v/{tag}-{label}-both?v=al"
                index = pfx + "tag: " + l2_key(uri + "\x1fvaridx", prefix="")
                kept = {index, l2_key(uri + "\x1fvarymark", pfx)}
                kept.update(l2_key(f"{uri}\x1fgen=0\x1flang2={lang}", pfx)
                            for lang in ("en", "fr"))
                _keyl2_variants(port, uri)
                assert wait_for(lambda kept=kept: kept <= stored_keys()), \
                    f"{label}: combined-failure variants not in L2"
                acl("-del", "-sscan")
                got = _keyl2_purge(port, uri)
                _keyl2_incomplete(got)
                body = json.loads(got[1])
                assert body.get("error") == "purge incomplete" \
                    and body.get("complete") is False, got
                assert kept <= stored_keys(), \
                    f"{label}: combined command refusal removed L2 keys"
                acl()
                got = _keyl2_purge(port, uri)
                assert got[0] == 200, (label, got)
                assert wait_for(lambda kept=kept: not kept & stored_keys()), \
                    f"{label}: healthy retry left variants in L2"
                for lang in (_EN, _FR):
                    assert _keyl2_missed(port, origin, uri,
                                         f"{tag}-{label}-both?v=al", lang), \
                        f"{label}: variant {lang} survived the healthy retry"
    finally:
        read_only(False)
        redis.cli("ACL", "DELUSER", user)


def test_purge_l2_refused_memcached(ng: Nginx, origin: Origin) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: memcached answers the delete with an error:
    503 "l2 delete failed" from PURGE and ?key=, with and without auto-Vary
    (its generation bump is not parked), with and without keepalive."""
    pfx = "ctrefm:"
    tag = f"rm{time.time_ns()}"
    fake = DirtyMemcached(ng.port + PORT_OFFSETS["keyl2_peer"], trailer=b"")
    fake.start()
    try:
        for keepalive in ("", "keepalive=4 keepalive_timeout=30s"):
            label = "pooled" if keepalive else "single"
            fake.delete_reply = None
            with _keyl2_server(ng, "cache_turbo_memcached", fake.port, pfx,
                               opts=keepalive) as (port, _):
                for route, purge in (("p", _keyl2_purge), ("k", _keyl2_key)):
                    uri = f"/c/{tag}-{label}-{route}"
                    for i in range(2):
                        _keyl2_prime(port, uri)
                        fake.delete_reply = b"SERVER_ERROR busy\r\n"
                        got = purge(port, uri)
                        assert got == (503, _L2_FAILED), (label, route, got)
                        fake.delete_reply = None
                        got = purge(port, uri)
                        assert got[0] == 200, (label, route, i, got)

                uri = f"/v/{tag}-{label}?v=al"
                _keyl2_variants(port, uri)
                fake.delete_reply = b"SERVER_ERROR busy\r\n"
                got = _keyl2_purge(port, uri)
                assert got == (503, _L2_FAILED), (label, got)
                fake.delete_reply = None
                for lang in (_EN, _FR):
                    assert _keyl2_missed(port, origin, uri,
                                         f"{tag}-{label}?v=al", lang), \
                        f"{label}: variant {lang} survived the failed purge"
    finally:
        fake.stop()


def test_purge_l2_down(ng: Nginx, origin: Origin) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: nothing listens on the L2 port. The refused
    connect is "l2 delete failed"; inside the connect backoff it arms, later
    deletes are "l2 delete not sent". L1 is purged each time."""
    dead = ng.port + PORT_OFFSETS["redis_dead"]
    tag = f"dn{time.time_ns()}"

    for directive in ("cache_turbo_redis", "cache_turbo_memcached"):
        kind = directive.rpartition("_")[2]
        with _keyl2_server(ng, directive, dead, "ctdown:") as (port, _):
            for route, purge in (("p", _keyl2_purge), ("k", _keyl2_key)):
                uri = f"/c/{tag}-{kind}-{route}"
                for i in range(2):
                    _keyl2_prime(port, uri)
                    got = purge(port, uri)
                    assert got == (503, _L2_FAILED), (kind, route, i, got)
                    assert _keyl2_missed(port, origin, uri, uri[2:]), \
                        f"{kind}/{route}: L1 entry survived"
            uri = f"/v/{tag}-{kind}?v=al"
            _keyl2_variants(port, uri)
            got = _keyl2_purge(port, uri)
            if "redis" in directive:
                _keyl2_incomplete(got)
            else:
                assert got == (503, _L2_FAILED), got
            if "memcached" in directive:
                # the generation bump orphans them; a Redis walk that cannot
                # reach the server leaves them, which the 500 says
                for lang in (_EN, _FR):
                    assert _keyl2_missed(port, origin, uri,
                                         f"{tag}-{kind}?v=al", lang), \
                        f"{kind}: variant {lang} survived"

        with _keyl2_server(ng, directive, dead, "ctdownb:",
                           backoff_all="60s") as (port, _):
            uri = f"/c/{tag}-{kind}-bo"
            _keyl2_prime(port, uri)
            got = _keyl2_purge(port, uri)
            assert got[0] == 503, (kind, got)
            assert wait_for(
                lambda uri=uri: _keyl2_purge(port, uri) == (503, _L2_NOT_SENT)), \
                f"{kind}: PURGE never answered 'not sent' in the backoff"
            _keyl2_prime(port, uri)
            got = _keyl2_key(port, uri)
            assert got == (503, _L2_NOT_SENT), (kind, got)
            assert _keyl2_missed(port, origin, uri, uri[2:]), \
                f"{kind}: L1 entry survived a delete that was not sent"


_DEL_SENT = b"$3\r\nDEL\r\n"


@contextlib.contextmanager
def _keyl2_proxy(ng: Nginx, redis: RedisServer
                 ) -> collections.abc.Iterator[DelayProxy]:
    """A proxy to Redis that holds back the replies a test marks."""
    proxy = DelayProxy(ng.port + PORT_OFFSETS["keyl2_peer"], redis.port)
    proxy.start()
    try:
        yield proxy
    finally:
        proxy.stop()


def _keyl2_hold(proxy: DelayProxy, seconds: float,
                marker: bytes = _DEL_SENT) -> None:
    proxy.watch([marker])
    proxy.hold(marker, seconds)


def test_purge_l2_late_answer(ng: Nginx, origin: Origin,
                              redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: PURGE and ?key= answer only once Redis has
    answered the delete. Within `timeout` that is 200, after it 503, and the
    late answer does not disturb the next purge."""
    pfx = "ctlate:"
    tag = f"la{time.time_ns()}"

    def timed(call, port: int, uri: str) -> tuple[float, tuple[int, str]]:
        began = time.monotonic()
        got = call(port, uri)
        return time.monotonic() - began, got

    with _keyl2_proxy(ng, redis) as proxy:
        with _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                           timeout="10s") as (port, _):
            for route, purge, uri in (
                    ("p", _keyl2_purge, f"/c/{tag}-p"),
                    ("k", _keyl2_key, f"/c/{tag}-k"),
                    ("v", _keyl2_purge, f"/v/{tag}-v?v=al")):
                if route == "v":
                    _keyl2_variants(port, uri)
                else:
                    _keyl2_prime(port, uri)
                _keyl2_hold(proxy, 0.6)
                took, got = timed(purge, port, uri)
                assert got[0] == 200 and '"purged":' in got[1], (route, got)
                assert took >= 0.6, \
                    f"{route}: answered in {took:.3f}s, before Redis did"

        with _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                           timeout="300ms") as (port, _):
            for route, purge, uri in (
                    ("p", _keyl2_purge, f"/c/{tag}-tp"),
                    ("k", _keyl2_key, f"/c/{tag}-tk"),
                    ("v", _keyl2_purge, f"/v/{tag}-tv?v=al")):
                if route == "v":
                    _keyl2_variants(port, uri)
                else:
                    _keyl2_prime(port, uri)
                _keyl2_hold(proxy, 5.0)
                took, got = timed(purge, port, uri)
                if route == "v":
                    _keyl2_incomplete(got)
                else:
                    assert got == (503, _L2_FAILED), (route, got)
                assert took >= 0.3, (route, took)
                proxy.watch([])
                if route != "v":
                    _keyl2_prime(port, uri)
                    got = purge(port, uri)
                    assert got[0] == 200, (route, got)


def _need_h2(ng: Nginx) -> None:
    """Fail, never skip, a client-gone arm that needs HTTP/2."""
    assert http2_style(str(ng.binary)) is not None, (
        f"{ng.binary} was built without --with-http_v2_module, so the "
        "HTTP/2 client-gone arms cannot run")


def _ended_after_wait(ended, want: int, seen: float, held: float,
                      what: str) -> None:
    """The abandoned request ends, and not before the wait it was in (the
    held reply or the timeout, `held` seconds from `seen`) is over."""
    assert wait_for(lambda: ended() == want), f"{what}: never ended"
    took = time.monotonic() - seen
    # `seen` is taken when the peer has the command, after nginx sent it
    assert took >= held - 0.25, f"{what}: ended early ({took:.3f}s)"


def test_purge_l2_client_gone(ng: Nginx, origin: Origin,
                              redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: the client leaves while PURGE or ?key= waits
    for Redis, by HTTP/2 RST or HTTP/1 close. A parked request ignores that
    until the answer or its timeout, then ends; the worker stays clean and
    serves the next purge. A delete that is answered after the client left
    still drops every auto-Vary variant from L1 and L2."""
    pfx = "ctgone:"
    tag = f"gn{time.time_ns()}"

    with _keyl2_proxy(ng, redis) as proxy, \
            _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                          timeout="1s") as (port, root):

        def log(name: str) -> str:
            return (root / name).read_text(errors="replace")

        def ended(line: str) -> int:
            return log("access.log").count(line)

        def pending(line: str, before: int, seen: float,
                    held: float) -> None:
            """The request has not ended while its reply is still held."""
            assert ended(line) == before, f"{line}: ended before the answer"
            late = time.monotonic() - seen
            assert late < held, f"{line}: checked too late ({late:.3f}s)"

        def close_h1(method: str, path: str) -> float:
            """Send over HTTP/1, close once Redis has the delete and return
            when that was. The later round trip shows nginx saw the close."""
            with socket.create_connection(("127.0.0.1", port), 5) as sock:
                sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\n"
                             "Content-Length: 0\r\n\r\n".encode())
                proxy.wait_seen(_DEL_SENT)
                seen = time.monotonic()
            fetch(port, "/_nol2")
            return seen

        # HTTP/1: the reply is written to a closed socket
        for method, path, line in (
                ("PURGE", f"/c/{tag}-h1", f"PURGE /c/{tag}-h1 "),
                ("POST", f"/_ok?key=/c/{tag}-h1k", "POST /_ok ")):
            _keyl2_prime(port, path.rpartition("=")[2])
            before = ended(line)
            _keyl2_hold(proxy, 0.8)
            seen = close_h1(method, path)
            pending(line, before, seen, 0.8)
            _ended_after_wait(lambda line=line: ended(line), before + 1,
                              seen, 0.8, f"{method} {path}")
            proxy.watch([])

        # answered within the timeout, after the client left
        def in_l2() -> set[str]:
            return set(redis.cli("--scan", "--pattern", pfx + "*").split())

        for how in ("close", "rst"):
            needle = f"{tag}-{how}?v=al"
            uri, line = f"/v/{needle}", f"PURGE /v/{tag}-{how} "
            old = in_l2()
            _keyl2_variants(port, uri)
            # two variants, their marker and the variant index
            assert wait_for(lambda old=old: len(in_l2() - old) >= 4), \
                f"{how}: variants not in L2: {in_l2() - old}"
            stored = in_l2() - old
            before = ended(line)
            _keyl2_hold(proxy, 0.8)
            if how == "rst":
                _need_h2(ng)
                client = H2Client(_keyl2_h2_port(ng))
                try:
                    client.send_request(uri, "PURGE")
                    proxy.wait_seen(_DEL_SENT)
                    seen = time.monotonic()
                    client.rst_stream()
                    client.ping(b"ctgone03")
                    client.wait_ping_ack(b"ctgone03")
                    pending(line, before, seen, 0.8)
                    _ended_after_wait(lambda line=line: ended(line),
                                      before + 1, seen, 0.8, how)
                finally:
                    client.close()
            else:
                seen = close_h1("PURGE", uri)
                pending(line, before, seen, 0.8)
                _ended_after_wait(lambda line=line: ended(line), before + 1,
                                  seen, 0.8, how)
            proxy.watch([])
            assert wait_for(lambda stored=stored: not stored & in_l2()), \
                f"{how}: left in L2: {stored & in_l2()}"
            for lang in (_EN, _FR):
                assert _keyl2_missed(port, origin, uri, needle, lang), \
                    f"{how}: variant {lang} survived"

        _need_h2(ng)
        cases = (
            ("PURGE", f"/c/{tag}-p", f"PURGE /c/{tag}-p ", _DEL_SENT),
            ("POST", f"/_ok?key=/c/{tag}-k", "POST /_ok ", _DEL_SENT),
            ("PURGE", f"/v/{tag}-v?v=al", f"PURGE /v/{tag}-v ", _DEL_SENT),
            ("PURGE", f"/v/{tag}-w?v=al", f"PURGE /v/{tag}-w ", b"SSCAN"),
        )
        for method, path, line, marker in cases:
            if path.startswith("/v/"):
                _keyl2_variants(port, path)
            else:
                _keyl2_prime(port, path.rpartition("=")[2])
            before = ended(line)
            # past the module's timeout: the delete (or walk) fails first
            _keyl2_hold(proxy, 3.0, marker)
            client = H2Client(_keyl2_h2_port(ng))
            try:
                client.send_request(path, method)
                proxy.wait_seen(marker)
                seen = time.monotonic()
                client.rst_stream()
                client.ping(b"ctgone01")
                client.wait_ping_ack(b"ctgone01")
                # the module's 1s timeout ends the wait before the hold does
                pending(line, before, seen, 1.0)
                _ended_after_wait(lambda line=line: ended(line), before + 1,
                                  seen, 1.0, f"{method} {path}")
            finally:
                client.close()
            proxy.watch([])

        uri = f"/c/{tag}-after"
        _keyl2_prime(port, uri)
        got = _keyl2_purge(port, uri)
        assert got == (200, '{"purged":1}\n'), got
        assert "[crit]" not in log("error.log"), log("error.log")


def test_purge_l2_wait_origin_fetches(ng: Nginx, origin: Origin,
                                      redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL, "always protect the origin": 20 clients ask
    for a page while its PURGE waits for Redis. The base costs one origin
    fetch (single flight); auto-Vary variants are still served from L1 until
    the walk that follows the answer."""
    import concurrent.futures

    pfx = "ctload:"
    tag = f"ld{time.time_ns()}"
    counts, waiting = {}, {}

    with _keyl2_proxy(ng, redis) as proxy, \
            _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                          timeout="30s", lock="on") as (port, _), \
            concurrent.futures.ThreadPoolExecutor(21) as pool:
        for kind, uri, needle, headers in (
                ("base", f"/c/{tag}-b", f"{tag}-b", None),
                ("variant", f"/v/{tag}-v?v=al", f"{tag}-v?v=al", _EN)):
            if headers:
                _keyl2_variants(port, uri)
            else:
                _keyl2_prime(port, uri)
            origin.delay = 0.3
            try:
                before = origin.hits_for(needle)
                _keyl2_hold(proxy, 4.0)
                purge = pool.submit(_keyl2_purge, port, uri)
                proxy.wait_seen(_DEL_SENT)
                gets = [pool.submit(fetch, port, uri, headers)
                        for _ in range(20)]
                statuses = {g.result()[0] for g in gets}
                waiting[kind] = not purge.done()
                counts[kind] = origin.hits_for(needle) - before
                assert statuses == {200}, (kind, statuses)
                assert purge.result()[0] == 200, (kind, purge.result())
            finally:
                origin.reset_delay()
            proxy.watch([])
            print(f"purge-wait origin fetches, {kind}: {counts[kind]} "
                  f"(PURGE still waiting: {waiting[kind]})")

    assert counts["base"] <= 1 and counts["variant"] == 0, counts
    assert all(waiting.values()), \
        f"PURGE answered before Redis did: {waiting}"


_UNLINK_SENT = b"$6\r\nUNLINK\r\n"


def _keyl2_seed(redis: RedisServer, pfx: str, count: int) -> None:
    """Write count keys under pfx in db 3."""
    redis.cli("-n", "3", "EVAL",
              "for i=1,tonumber(ARGV[2]) do "
              "redis.call('SET', ARGV[1]..'seed:'..i, 'x') end",
              "0", pfx, str(count))


def _keyl2_left(redis: RedisServer, pfx: str) -> list[str]:
    return redis.cli("-n", "3", "--scan", "--pattern", pfx + "*").split()


def _keyl2_all(port: int) -> tuple[int, dict]:
    s, b, _ = fetch(port, "/_ok?all=1", method="POST")
    return s, json.loads(b)


def _keyl2_all_incomplete(reply: tuple[int, dict]) -> None:
    s, b = reply
    assert s == 500 and b.get("l2") == "incomplete" \
        and b.get("reason") == "error", reply


def test_purge_l2_all_refused_redis(ng: Nginx, origin: Origin,
                                    redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: ?all=1 waits for each page's UNLINK. Redis
    refusing it (ACL without UNLINK, or a read-only replica) is 500
    "l2":"incomplete", the L2 keys stay and L1 is still purged."""
    pfx, user = "ctallref:", "ctnounlink"
    tag = f"ar{time.time_ns()}"

    def acl(*rules: str) -> None:
        redis.cli("ACL", "SETUSER", user, "reset", "on", ">aclpw", "~*",
                  "+@all", *rules)

    def read_only(on: bool) -> None:
        # an unreachable master: the node keeps its keys, refuses writes
        if on:
            redis.cli("REPLICAOF", "127.0.0.1",
                      str(ng.port + PORT_OFFSETS["redis_dead"]))
        else:
            redis.cli("REPLICAOF", "NO", "ONE")

    try:
        acl()
        with _keyl2_server(ng, "cache_turbo_redis", redis.port, pfx,
                           opts=f"db=3 user={user} password=aclpw") as (port, _):
            for label, refuse, allow in (
                    ("acl", lambda: acl("-unlink"), acl),
                    ("readonly", lambda: read_only(True),
                     lambda: read_only(False))):
                uri = f"/c/{tag}-{label}"
                key = l2_key(uri, pfx)
                _keyl2_prime(port, uri)
                assert wait_for(lambda key=key: redis.cli(
                    "-n", "3", "EXISTS", key) == "1"), f"{uri} not in L2"
                refuse()
                got = _keyl2_all(port)
                allow()
                _keyl2_all_incomplete(got)
                if ng.fault_injection:
                    assert got[1].get("scan_pages") == 1, (label, got)
                assert key in _keyl2_left(redis, pfx), (label, "L2 copy gone")
                redis.cli("-n", "3", "DEL", key)
                assert _keyl2_missed(port, origin, uri, uri[3:]), \
                    f"{label}: L1 entry survived the failed purge"
                got = _keyl2_all(port)
                assert got[0] == 200 and "l2" not in got[1], (label, got)
    finally:
        read_only(False)
        redis.cli("ACL", "DELUSER", user)


def test_purge_l2_all_pages_redis(ng: Nginx, origin: Origin,
                                  redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: a healthy ?all=1 walk that parks on every
    page's UNLINK reply reaches the end: 200 without "l2", several pages, the
    prefix empty and L1 purged."""
    pfx = "ctallpages:"
    uri = f"/c/ap{time.time_ns()}"

    with _keyl2_server(ng, "cache_turbo_redis", redis.port, pfx,
                       opts="db=3", timeout="5s") as (port, _):
        _keyl2_prime(port, uri)
        assert wait_for(lambda: redis.cli(
            "-n", "3", "EXISTS", l2_key(uri, pfx)) == "1"), f"{uri} not in L2"
        _keyl2_seed(redis, pfx, 3000)
        got = _keyl2_all(port)
        assert got[0] == 200 and "l2" not in got[1], got
        if ng.fault_injection:
            assert got[1].get("scan_pages", 0) > 1, got
        left = _keyl2_left(redis, pfx)
        assert not left, f"{len(left)} keys left after a 200"
        assert _keyl2_missed(port, origin, uri, uri[3:]), "L1 entry survived"


def test_purge_l2_all_lost_redis(ng: Nginx, redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: the UNLINK reply of an ?all=1 page comes
    after `timeout`, or the connection closes before it: 500 "l2":"incomplete",
    and the next purge answers 200."""
    import concurrent.futures

    pfx = "ctalllost:"

    with _keyl2_proxy(ng, redis) as proxy, \
            _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                          opts="db=3", timeout="300ms") as (port, _):
        _keyl2_seed(redis, pfx, 3)
        _keyl2_hold(proxy, 3.0, _UNLINK_SENT)
        _keyl2_all_incomplete(_keyl2_all(port))
        proxy.watch([])
        _keyl2_seed(redis, pfx, 3)
        got = _keyl2_all(port)
        assert got[0] == 200 and "l2" not in got[1], got

    with concurrent.futures.ThreadPoolExecutor(1) as pool, \
            _keyl2_proxy(ng, redis) as proxy, \
            _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                          opts="db=3", timeout="30s") as (port, _):
        _keyl2_seed(redis, pfx, 3)
        _keyl2_hold(proxy, 20.0, _UNLINK_SENT)
        purge = pool.submit(_keyl2_all, port)
        proxy.wait_replied(_UNLINK_SENT)
        assert not purge.done(), "answered before the UNLINK reply"
        began = time.monotonic()
        proxy.stop()
        _keyl2_all_incomplete(purge.result())
        assert time.monotonic() - began < 15, "waited for the timeout"


def test_purge_l2_all_client_gone(ng: Nginx, redis: RedisServer) -> None:
    """CT1222W-PURGE-KEY-L2-FAIL: the client leaves while ?all=1 waits for a
    page's UNLINK reply (HTTP/2 RST, HTTP/1 reset). The request keeps waiting,
    then ends once, the worker stays clean and the next purge answers 200."""
    pfx = "ctallgone:"
    line = "POST /_ok "

    with _keyl2_proxy(ng, redis) as proxy, \
            _keyl2_server(ng, "cache_turbo_redis", proxy.port, pfx,
                          opts="db=3", timeout="1s") as (port, root):

        def ended() -> int:
            return (root / "access.log").read_text(errors="replace").count(line)

        _keyl2_seed(redis, pfx, 3)
        before = ended()
        _keyl2_hold(proxy, 3.0, _UNLINK_SENT)
        _need_h2(ng)
        client = H2Client(_keyl2_h2_port(ng))
        try:
            client.send_request("/_ok?all=1", "POST")
            proxy.wait_seen(_UNLINK_SENT)
            seen = time.monotonic()
            client.rst_stream()
            client.ping(b"ctgone02")
            client.wait_ping_ack(b"ctgone02")
            assert ended() == before, "h2: the reset ended the wait"
            # the module's 1s timeout ends the wait before the hold does
            assert time.monotonic() - seen < 1.0, "h2: checked too late"
            _ended_after_wait(ended, before + 1, seen, 1.0, "h2")
        finally:
            client.close()
        proxy.watch([])

        _keyl2_seed(redis, pfx, 3)
        before = ended()
        _keyl2_hold(proxy, 0.8, _UNLINK_SENT)
        with socket.create_connection(("127.0.0.1", port), 5) as sock:
            sock.sendall(b"POST /_ok?all=1 HTTP/1.1\r\nHost: x\r\n"
                         b"Content-Length: 0\r\n\r\n")
            proxy.wait_seen(_UNLINK_SENT)
            seen = time.monotonic()
            # linger 0: close() sends a reset
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))
        # the round trip shows nginx has seen the reset
        fetch(port, "/_nol2")
        assert ended() == before, "h1: the reset ended the wait"
        assert time.monotonic() - seen < 0.8, "h1: checked too late"
        _ended_after_wait(ended, before + 1, seen, 0.8, "h1")
        proxy.watch([])

        _keyl2_seed(redis, pfx, 3)
        s, b, _ = fetch(port, "/_ok?all=1", method="POST",
                        headers={"X-Mark": "ctlast"})
        assert s == 200 and "l2" not in json.loads(b), (s, b)
        assert wait_for(lambda: f"{line}200 ctlast" in
                        (root / "access.log").read_text(errors="replace")), \
            "the last purge never reached the access log"
        assert ended() == before + 2, "a request ended more than once"
        errors = (root / "error.log").read_text(errors="replace")
        assert "[crit]" not in errors, errors


def test_admin_all_zero_does_not_purge(ng: Nginx) -> None:
    """COR-10: only the exact ?all=1 purges; ?all=0 (a typo) must NOT destroy the
    zone — the entry stays cached."""
    fetch(ng.port, "/c/azkeep")                        # miss -> cached
    _, _, h = fetch(ng.port, "/c/azkeep")
    assert h.get("x-cache") == "HIT", "should be cached before the ?all=0 attempt"
    fetch(ng.port, "/_cache?all=0", method="POST")     # must purge nothing
    _, _, h2 = fetch(ng.port, "/c/azkeep")
    assert h2.get("x-cache") == "HIT", "?all=0 wrongly purged the entry"


def test_admin_purge_all(ng: Nginx) -> None:
    """POST /_cache?all=1 empties the zone."""
    import json
    fetch(ng.port, "/c/a1")
    fetch(ng.port, "/c/a2")
    fetch(ng.port, "/c/a3")
    s, b, _ = fetch(ng.port, "/_cache?all=1", method="POST")
    assert s == 200, f"purge-all status {s}"
    assert json.loads(b)["purged"] >= 1, f"purge-all count: {b}"
    # everything is now a miss
    _, _, h = fetch(ng.port, "/c/a1")
    assert "x-cache" not in h, "purge-all should have emptied the zone"


def test_admin_gating(ng: Nginx) -> None:
    """A deny-all admin location returns 403 (gating works)."""
    s, _, _ = fetch(ng.port, "/_cache_denied")
    assert s == 403, f"deny-all admin returned {s}, expected 403"


def test_warm_populates(ng: Nginx, origin: Origin) -> None:
    """v3-3: POST /_cache?url=<u> fires a background subrequest that hits origin
    once and stores the result, so a never-before-fetched URL is a HIT on its
    first real visit — without that visit touching the origin again."""
    import json
    uri = "/c/warm-pop"
    base = origin.hits_for("warm-pop")
    stores_before = _admin_stat(ng, "stores")
    s, b, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST")
    assert s == 200, f"warm status {s}"
    assert json.loads(b)["warmed"] == 1, f"warmed count: {b}"
    # the bg subrequest reaching origin proves the fetch, not the store: wait
    # for the zone's `stores` counter (objects final in L1) without touching
    # the origin
    assert wait_for(lambda: origin.hits_for("warm-pop") == base + 1), \
        "warm subrequest never hit the origin"
    assert wait_for(lambda: _admin_stat(ng, "stores") > stores_before), \
        "warm subrequest hit the origin but never stored"
    after = origin.hits_for("warm-pop")
    # first real visit must be served from the warm-populated entry
    s2, _, h2 = fetch(ng.port, uri)
    assert s2 == 200
    assert h2.get("x-cache") == "HIT", \
        f"warm did not populate the cache (X-Cache={h2.get('x-cache')})"
    assert origin.hits_for("warm-pop") == after, \
        f"GET after warm hit the origin ({origin.hits_for('warm-pop')} vs {after})"


_AUTHN_USER = "ctadmin"
_AUTHN_PASS = "ct-authn-pass"


def _basic(user: str, password: str) -> dict:
    """Authorization header for HTTP Basic credentials."""
    import base64

    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


@contextlib.contextmanager
def _authn_server(ng: Nginx, auth: bool = True
                  ) -> collections.abc.Iterator[tuple[int, pathlib.Path]]:
    """Private one-worker nginx on its own port: zone `authn` served by a
    cached location (/c/) and an autotune location (/ats/), administered at
    /_cache. With auth=True the admin location sits behind core auth_basic
    (access phase, before the module's content handler); the htpasswd file is
    written into the run's temp dir with a {PLAIN} entry. auth=False is the
    negative-control config (HG-ADMIN-AUTHN-TEST). Yields (port, root); the
    notice-level error log is root/error.log. Shutdown rc is checked."""
    import pathlib
    import subprocess
    import sys
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    with tempfile.TemporaryDirectory(prefix="admin-authn-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        (root / "logs").mkdir()
        htpasswd = root / "htpasswd"
        htpasswd.write_text(f"{_AUTHN_USER}:{{PLAIN}}{_AUTHN_PASS}\n")
        htpasswd.chmod(0o644)
        port = ng.port + PORT_OFFSETS["admin_authn"]
        marker = root.name
        auth_lines = (f"auth_basic \"admin\"; auth_basic_user_file {htpasswd}; "
                      if auth else "")
        (root / "nginx.conf").write_text(
            f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
            f"error_log {root}/error.log notice;\n"
            "events {}\nhttp { access_log off; cache_turbo_zone name=authn 4m; "
            f"server {{ listen 127.0.0.1:{port}; "
            f"location = /_cache {{ add_header X-Authn-Probe {marker} always; "
            f"{auth_lines}cache_turbo_admin authn; }} "
            "location /c/ { cache_turbo authn; cache_turbo_key $uri; "
            "cache_turbo_valid 60s; "
            f"proxy_pass http://127.0.0.1:{ng.origin_port}/; }} "
            "location /ats/ { cache_turbo authn; cache_turbo_key $uri; "
            "cache_turbo_valid 60s; cache_turbo_autotune on; "
            "cache_turbo_background_update off; "
            f"proxy_pass http://127.0.0.1:{ng.origin_port}/; }} }} }}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c",
                               str(root / "nginx.conf")]
        process = spawn_group(command, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    # /c/ proxies to the origin; readiness needs only a reply
                    _, _, probe = fetch(port, "/_cache")
                except OSError:
                    time.sleep(0.05)
                    continue
                assert process.poll() is None, \
                    f"isolated admin-authn nginx exited early rc={process.returncode}"
                # a foreign listener on the port also answers; only the
                # per-instance marker proves the reply came from our nginx
                if probe.get("x-authn-probe") == marker:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("isolated admin-authn nginx did not start")
            yield port, root
        finally:
            failed = sys.exc_info()[0] is not None
            returncode = _stop_admin_server(process)
            if not failed:
                assert returncode in (0, -15), f"admin-authn nginx exit {returncode}"


def _admin_authn_oracles(ng: Nginx, origin: Origin, auth: bool) -> None:
    """HG-ADMIN-AUTHN-TEST: the admin endpoint behind nginx core auth_basic on
    its own listener. auth_basic runs in the access phase, ahead of the
    module's admin content handler (src/ngx_http_cache_turbo_access.c), so an
    unauthenticated or wrong-password request must be refused with 401 BEFORE
    any purge/warm/autotune work. Each refusal carries a side-effect proof:

    (a) no-credential POST ?key= (also PUT/DELETE) -> 401, entry still a HIT,
        origin hit count unchanged; (d) wrong password, same proof;
    (b) no-credential POST ?url= -> 401, origin never sees the path (no warm);
    (c) no-credential POST ?action=autotune&value=1 -> 401, autotuned_beta and
        autotuned_load unchanged (an accepted force over the primed slow miss
        window publishes a verdict > 0); cost_ms is excluded, it is a live
        average that every origin miss moves;
    (e) authenticated POST purge (entry then a MISS), warm (origin hit, then
        a HIT) and autotune (200, verdict > 0) all succeed;
    (f) CSRF-shaped GET mutations (?key=, ?all=1, ?url=, ?action=autotune&value=1):
        unauthenticated -> 401; authenticated -> observed 200 (the read-only
        stats body), and nothing mutates: entry still a HIT, no warm origin
        hit, tune state unchanged. The module itself refuses GET mutation, so
        no config change can turn (f)-authenticated red; it stays because it
        asserts the real read-only GET contract under auth. The 405 method
        gate is covered by test_admin_unsupported_method_405.

    The `auth` parameter exists for the negative control only: auth=False
    drops auth_basic from the admin location, which turns (a)-(c) red."""
    import json

    good = _basic(_AUTHN_USER, _AUTHN_PASS)
    bad = _basic(_AUTHN_USER, "wrong-password")
    origin.delay = 0.04
    try:
        with _authn_server(ng, auth) as (port, _root):
            def tune() -> tuple:
                s, b, _ = fetch(port, "/_cache", headers=good if auth else None)
                assert s == 200, f"authenticated stats status {s}"
                st = json.loads(b)
                return (st["autotuned_beta"], st["cost_ms"])

            def forced() -> tuple:
                # Only what an accepted ?action=autotune force publishes.
                # cost_ms is the zone's live average of every origin miss
                # (shm.c: cost_sum_ms / cost_count), so the (a)/(b) seeds and
                # any window tick move it without a force; it is no oracle.
                _, b, _ = fetch(port, "/_cache", headers=good if auth else None)
                st = json.loads(b)
                return (st["autotuned_beta"], st["autotuned_load"])

            def purge_target(tag: str) -> str:
                s0, _, _ = fetch(port, f"/c/{tag}")
                assert s0 == 200, f"seed {tag} status {s0}"
                assert wait_for(lambda: fetch(port, f"/c/{tag}")[2].get("x-cache")
                                == "HIT"), f"{tag} never became a HIT"
                return f"/c/{tag}"

            def still_hit(uri: str, base: int, tag: str, what: str) -> None:
                s2, _, h2 = fetch(port, uri)
                assert s2 == 200 and h2.get("x-cache") == "HIT", \
                    f"{what}: entry is no longer a HIT ({s2}, {h2.get('x-cache')})"
                assert origin.hits_for(tag) == base, \
                    f"{what}: origin hit count moved ({origin.hits_for(tag)} vs {base})"

            # Prime the autotune window so an accepted force would publish a verdict.
            fetch(port, "/ats/authn-seed")
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=16) as ex:
                list(ex.map(lambda i: fetch(port, f"/ats/authn-k{i}"), range(110)))
            tune_before = tune()
            assert tune_before[0] == 0, \
                f"tune state not pristine before the oracles: {tune_before}"

            # (a) + (d) no-credential / wrong-password purge by key
            tag = "authn-keep"
            uri = purge_target(tag)
            base = origin.hits_for(tag)
            for method in ("POST", "PUT", "DELETE"):
                s, _, h = fetch(port, f"/_cache?key={uri}", method=method)
                assert s == 401, f"(a) unauthenticated {method} key purge status {s}"
                assert "www-authenticate" in h, f"(a) 401 without a challenge: {h}"
                still_hit(uri, base, tag, f"(a) {method} no credentials")
            s, _, _ = fetch(port, f"/_cache?key={uri}", method="POST", headers=bad)
            assert s == 401, f"(d) wrong-password key purge status {s}"
            still_hit(uri, base, tag, "(d) wrong password")
            s, _, _ = fetch(port, "/_cache?all=1", method="POST")
            assert s == 401, f"(a) unauthenticated purge-all status {s}"
            still_hit(uri, base, tag, "(a) purge-all no credentials")

            # (b) no-credential warm: the origin never sees the path
            warm_tag = "authn-warm-unauth"
            s, _, _ = fetch(port, f"/_cache?url=/c/{warm_tag}", method="POST")
            assert s == 401, f"(b) unauthenticated warm status {s}"
            s, _, _ = fetch(port, f"/_cache?url=/c/{warm_tag}", method="POST",
                            headers=bad)
            assert s == 401, f"(d) wrong-password warm status {s}"
            time.sleep(0.5)             # a (wrongly) accepted warm is asynchronous
            assert origin.hits_for(warm_tag) == 0, \
                "(b) a refused warm still reached the origin"

            # (c) no-credential autotune force: tune state unchanged
            forced_before = forced()    # right before (c): a short window
            s, _, _ = fetch(port, "/_cache?action=autotune&value=1", method="POST")
            assert s == 401, f"(c) unauthenticated autotune status {s}"
            s, _, _ = fetch(port, "/_cache?action=autotune&value=1", method="POST",
                            headers=bad)
            assert s == 401, f"(d) wrong-password autotune status {s}"
            assert forced() == forced_before, \
                "(c) refused autotune changed the tune state"

            # (f) CSRF-shaped GET mutations, unauthenticated then authenticated
            warm_get = "authn-warm-get"
            gets = (f"/_cache?key={uri}", "/_cache?all=1",
                    f"/_cache?url=/c/{warm_get}", "/_cache?action=autotune&value=1")
            for query in gets:
                s, _, _ = fetch(port, query)
                assert s == 401, f"(f) unauthenticated GET {query} status {s}"
            for query in gets:
                s, b, _ = fetch(port, query, headers=good)
                assert s == 200, f"(f) authenticated GET {query} status {s}"
                st = json.loads(b)
                assert "autotuned_beta" in st and "cost_ms" in st, \
                    f"(f) authenticated GET {query} is not the stats body: {b[:200]}"
            time.sleep(0.5)
            assert origin.hits_for(warm_get) == 0, "(f) a GET ?url= warmed the cache"
            assert forced() == forced_before, \
                "(f) a GET ?action=autotune changed the tune"
            still_hit(uri, base, tag, "(f) GET mutations")

            # (e) authenticated mutations succeed
            s, b, _ = fetch(port, f"/_cache?key={uri}", method="POST", headers=good)
            assert s == 200 and json.loads(b)["purged"] == 1, f"(e) purge: {s} {b}"
            s, _, h = fetch(port, uri)
            assert s == 200 and h.get("x-cache") != "HIT", \
                f"(e) authenticated purge did not yield a fresh 200 ({s}, {h.get('x-cache')})"
            assert origin.hits_for(tag) == base + 1, \
                f"(e) post-purge read did not refill from the origin " \
                f"({origin.hits_for(tag)} vs {base + 1})"
            warm_ok = "authn-warm-ok"

            def stores() -> int:
                s, b, _ = fetch(port, "/_cache", headers=good if auth else None)
                assert s == 200, f"(e) authenticated stats status {s}"
                return int(json.loads(b)["stores"])

            # the post-purge refill's own store must land before the baseline
            assert wait_for(lambda: fetch(port, uri)[2].get("x-cache") == "HIT"), \
                "(e) post-purge refill never became a HIT"
            stores_before = stores()
            s, b, _ = fetch(port, f"/_cache?url=/c/{warm_ok}", method="POST",
                            headers=good)
            assert s == 200 and json.loads(b)["warmed"] == 1, f"(e) warm: {s} {b}"
            assert wait_for(lambda: origin.hits_for(warm_ok) == 1), \
                "(e) authenticated warm never reached the origin"
            # the origin hit proves the fetch, not the store; wait on the
            # zone's stores counter, which never touches the origin
            assert wait_for(lambda: stores() > stores_before), \
                "(e) authenticated warm reached the origin but never stored"
            s, _, h = fetch(port, f"/c/{warm_ok}")
            assert s == 200 and h.get("x-cache") == "HIT", \
                f"(e) warm did not populate ({s}, {h.get('x-cache')})"
            assert origin.hits_for(warm_ok) == 1, "(e) HIT after warm hit the origin"
            s, b, _ = fetch(port, "/_cache?action=autotune&value=1", method="POST",
                            headers=good)
            assert s == 200, f"(e) authenticated autotune status {s}"
            assert json.loads(b)["autotuned_beta"] > 0, \
                f"(e) authenticated autotune published no verdict: {b}"
    finally:
        origin.reset_delay()
        drain_origin(origin)


def test_admin_behind_auth_basic(ng: Nginx, origin: Origin) -> None:
    """HG-ADMIN-AUTHN-TEST: see _admin_authn_oracles (oracles a-f)."""
    _admin_authn_oracles(ng, origin, True)


_OUTCOME_FIELDS = ("stores", "refresh_successes", "refresh_failures",
                   "refreshes")


def _outcome_snap(ng: Nginx) -> dict:
    """One /_cache read of the four counters the outcome test pins."""
    _, b, _ = fetch(ng.port, "/_cache")
    d = json.loads(b)
    return {k: int(d[k]) for k in _OUTCOME_FIELDS}


def _outcome_delta(ng: Nginx, base: dict, want: dict, what: str,
                   timeout: float = 5.0, settle: float = 0.4) -> dict:
    """Poll /_cache to a bounded deadline until every counter's delta against
    `base` equals `want` EXACTLY (missing keys must stay 0). refresh_successes
    and refresh_failures are bumped by a pool cleanup that runs when the
    PARENT request's pool is freed, so they land after the response; a short
    bounded stability window then proves the value did not overshoot."""
    full = {k: want.get(k, 0) for k in _OUTCOME_FIELDS}
    state: dict = {}

    def _match() -> bool:
        cur = _outcome_snap(ng)
        state["d"] = {k: cur[k] - base[k] for k in _OUTCOME_FIELDS}
        return state["d"] == full

    assert wait_for(_match, timeout=timeout, interval=0.05), \
        f"{what}: counter deltas {state.get('d')} != expected {full}"
    # exactness: no overshoot while the response path settles
    moved = wait_for(lambda: not _match(), timeout=settle, interval=0.05) \
        if settle else False
    assert not moved, \
        f"{what}: counters moved past the expected {full} -> {state['d']}"
    return state["d"]


def _settle_refresh(ng: Nginx, base: dict, what: str,
                    timeout: float = 5.0, settle: float = 0.4) -> None:
    """Wait (bounded) until a refresh started after `base` has fully landed:
    refresh_successes + refresh_failures moved by >= 1 against `base`, then
    stayed unchanged for `settle`. Fails loudly on timeout, never continues."""
    def _done() -> bool:
        cur = _outcome_snap(ng)
        return (cur["refresh_successes"] + cur["refresh_failures"]
                - base["refresh_successes"] - base["refresh_failures"]) >= 1

    assert wait_for(_done, timeout=timeout, interval=0.05), \
        f"{what}: background refresh did not complete within {timeout}s"
    landed = _outcome_snap(ng)
    assert not wait_for(lambda: _outcome_snap(ng) != landed, timeout=settle,
                        interval=0.05), \
        f"{what}: refresh counters still moving after landing"


def test_stats_outcomes_store_refresh(ng: Nginx, origin: Origin) -> None:
    """CT-STATS-OUTCOMES-STORE-REFRESH: `stores`, `refresh_successes` and
    `refresh_failures` move by EXACT deltas on the real request paths.

    (a) cold miss stores +1; an L1 hit moves nothing.
    (b) stale serve + background refresh: origin 200 -> successes +1 (and the
        refresh's own store +1); origin 304 freshen -> successes +1, no store;
        origin 503 and a dropped connection -> failures +1, no store.
    (c) admin warm (POST /_cache?url=) stores but moves neither refresh counter.
    (d) `refreshes` moves per won dice AND per 304 freshen, while successes +
        failures count once per warm subrequest: the 304 case shows
        refreshes +2 against successes +1.
    Refresh counters land when the parent request pool is freed (after the
    response), hence the bounded polling; every assertion is an exact delta.
    """
    drain_origin(origin)

    def _stale_read(uri: str, base_body: str) -> None:
        s, b, h = fetch(ng.port, uri)
        assert s == 200 and h.get("x-cache") == "STALE" and b == base_body, \
            f"{uri}: expected the stale copy, got {s} {h.get('x-cache')} {b!r}"

    def _prime(uri: str):
        """Store `uri` cold and prove one L1 HIT, returning (uri, body).

        The /swr/ and /swr304/ locations use `cache_turbo_valid 1s` and the
        lookup is fresh only while `ngx_time() < fresh_until` (whole seconds),
        so the miss and the HIT must land in the same wall-clock second. Start
        just after a second tick (large margin) and, if the measured wall time
        still shows a tick between the two fetches (ASan / multi-worker
        delay), the entry legitimately aged: retry on a fresh URI, bounded.
        A HIT regression inside one second still fails the assert below; STALE
        is never accepted as a pass."""
        for attempt in range(4):
            u = uri if attempt == 0 else f"{uri}-r{attempt}"
            # wait until the wall clock is 0.02-0.15s past a tick
            frac = time.time() % 1.0
            if frac > 0.15:
                time.sleep(1.02 - frac)
            t0 = time.time()
            base = _outcome_snap(ng)
            s, b, _h = fetch(ng.port, u)
            assert s == 200 and b, f"prime {u} failed: {s} {b!r}"
            # fetch the HIT right after the miss, with no stats read between
            s2, b2, h2 = fetch(ng.port, u)
            t1 = time.time()
            if int(t0) != int(t1) and h2.get("x-cache") == "STALE":
                # A whole-second boundary was crossed. If that STALE serve
                # started a background refresh (stale age >= 1s), let it land
                # before the next attempt's baseline, or its stores/refresh
                # counters would leak into that attempt's exact delta.
                cur = _outcome_snap(ng)
                if cur["refreshes"] != base["refreshes"]:
                    _settle_refresh(ng, base, f"discarded prime {u}")
                continue
            assert s2 == 200 and h2.get("x-cache") == "HIT" and b2 == b, \
                f"{u}: expected HIT, got {s2} {h2.get('x-cache')}"
            # one combined exact delta covers both: the cold miss stores +1
            # and the L1 hit moves nothing. The store runs inside the
            # response path: no async settle needed.
            _outcome_delta(ng, base, {"stores": 1},
                           f"(a) cold miss + (a) L1 hit {u}", settle=0)
            return u, b
        raise AssertionError(f"{uri}: second boundary crossed on every prime")

    tag = f"{time.time_ns()}"

    # (b1) origin 200 refresh: stale serve, refresh stores, success +1.
    uri = f"/swr/so200-{tag}"
    uri, body = _prime(uri)
    time.sleep(2.3)                      # >=1s INTO the stale window: the
                                         # dice threshold is whole-second based
    base = _outcome_snap(ng)
    _stale_read(uri, body)
    _outcome_delta(ng, base, {"stores": 1, "refresh_successes": 1,
                              "refreshes": 1}, "(b) origin 200 refresh")
    drain_origin(origin)

    # (b2) origin 304 freshen: success +1, nothing stored, refreshes +2 (d).
    uri = f"/swr304/vld304-so-{tag}"
    uri, body = _prime(uri)
    time.sleep(2.3)
    base = _outcome_snap(ng)
    _stale_read(uri, body)
    _outcome_delta(ng, base, {"refresh_successes": 1, "refreshes": 2},
                   "(b)/(d) origin 304 freshen")
    drain_origin(origin)

    # (b3) origin 503 and (b4) dropped connection: failures +1 each.
    for label, attr in (("503", "fail"), ("dropped", "drop")):
        uri = f"/swr/so{label}-{tag}"
        uri, body = _prime(uri)
        time.sleep(2.3)
        base = _outcome_snap(ng)
        setattr(origin, attr, True)
        try:
            _stale_read(uri, body)
            _outcome_delta(ng, base, {"refresh_failures": 1, "refreshes": 1},
                           f"(b) origin {label} refresh")
        finally:
            setattr(origin, attr, False)
            drain_origin(origin)

    # (c) admin warm: the store counts, the refresh counters never move.
    uri = f"/swr/sowarm-{tag}"
    path = uri.rsplit("/", 1)[1]
    base = _outcome_snap(ng)
    s, b, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST")
    assert s == 200 and json.loads(b)["warmed"] == 1, f"warm: {s} {b!r}"
    assert wait_for(lambda: origin.hits_for(path) == 1), \
        "warm subrequest never reached the origin"
    _outcome_delta(ng, base, {"stores": 1}, "(c) admin warm")
    drain_origin(origin)


def test_stats_refresh_store_head(ng: Nginx, origin: Origin) -> None:
    """CT-STATS-REFRESH-SH-IT: the GET fill that `cache_turbo_store_head`
    starts for a cold HEAD miss counts as a warm subrequest outcome but is not
    a refresh (docs/admin-stats-contract.md, store and refresh outcomes).

    (a) cold HEAD fill, origin 200 -> stores +1 and refresh_successes +1;
        `refreshes` and refresh_failures stay put (exactly one outcome).
        Negative control: a cold HEAD on /shoff/ (store_head off) fires no
        fill, so every counter stays at zero.
    (b) cold HEAD fill, origin 503 on /shfail/ (`cache_turbo_valid 503`) ->
        the 5xx is stored: stores +1 AND refresh_failures +1, `refreshes`
        and refresh_successes stay put. Negative control: the same 503 origin
        on /sh/ (no 5xx rule) stores nothing and moves only refresh_failures.
    """
    drain_origin(origin)
    tag = f"{time.time_ns()}"

    def _head_fill(prefix: str, want: dict, what: str, fail: bool = False,
                   fills: bool = True) -> None:
        uri = f"/{prefix}/stsh-{tag}-{what.split()[0]}"
        base = _outcome_snap(ng)
        origin.fail = fail
        try:
            hs, _, _ = fetch(ng.port, uri, method="HEAD")
            if fills:
                assert wait_for(
                    lambda: origin.hits_for_method("GET", uri) > 0), \
                    f"{what}: the cold HEAD never fired the fill GET"
            else:
                # the control only proves anything when the HEAD itself was
                # served (200) and went to the origin exactly once
                assert hs == 200, f"{what}: cold HEAD status {hs}"
                assert wait_for(
                    lambda: origin.hits_for_method("HEAD", uri) == 1), \
                    f"{what}: expected exactly one origin HEAD for the URI"
                time.sleep(0.3)
                assert origin.hits_for_method("HEAD", uri) == 1, \
                    f"{what}: more than one origin HEAD for the URI"
                assert origin.hits_for_method("GET", uri) == 0, \
                    f"{what}: a fill GET was fired with store_head off"
            _outcome_delta(ng, base, want, what)
            if not fills:
                # and the window did not hide a late fill GET or a repeat HEAD
                assert origin.hits_for_method("HEAD", uri) == 1, \
                    f"{what}: origin HEAD count moved during the window"
                assert origin.hits_for_method("GET", uri) == 0, \
                    f"{what}: a fill GET arrived during the window"
        finally:
            origin.fail = False
            drain_origin(origin)

    # (a) origin 200 fill: one outcome (success), one store, no refresh.
    _head_fill("sh", {"stores": 1, "refresh_successes": 1},
               "a-200 cold HEAD fill")
    # (a) control: store_head off, no fill, nothing moves.
    _head_fill("shoff", {}, "a-off cold HEAD without fill", fills=False)
    # (b) origin 503 stored over a cold key: stores +1 and failures +1.
    _head_fill("shfail", {"stores": 1, "refresh_failures": 1},
               "b-503 cold HEAD fill stored", fail=True)
    # (b) control: no 5xx valid rule, the 503 is not stored, failure only.
    _head_fill("sh", {"refresh_failures": 1},
               "b-503 cold HEAD fill unstored", fail=True)


def test_warm_root_and_trailing_slash_still_warm(ng: Nginx, origin: Origin) -> None:
    """ADMIN-WARM-ONEPAST: the URI-segment scanner must accept both the root
    path (`/`) and a trailing-slash path without ever walking past the tail
    sentinel. Both are valid warms and must store normally."""
    tag = f"warm-tail-{time.time()}"
    root = f"/wc/{tag}/"
    base = origin.hits_for(tag)

    s_root, b_root, _ = fetch(ng.port, "/_cache?url=/", method="POST")
    assert s_root == 200, f"root warm status {s_root}"
    assert json.loads(b_root)["warmed"] == 1, f"root warmed count: {b_root}"

    s, b, _ = fetch(ng.port, f"/_cache_wc?url={root}", method="POST")
    assert s == 200, f"trailing-slash warm status {s}"
    assert json.loads(b)["warmed"] == 1, f"trailing-slash warmed count: {b}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "trailing-slash warm subrequest never reached origin"
    time.sleep(0.2)
    after = origin.hits_for(tag)
    _, _, h = fetch(ng.port, root)
    assert h.get("x-cache") == "HIT", \
        f"trailing-slash warm did not populate the cache (X-Cache={h.get('x-cache')})"
    assert origin.hits_for(tag) == after, \
        "trailing-slash GET hit the origin instead of the warmed entry"


def test_warm_admin_no_uri_proxy_pass_no_ubsan_abort(ng: Nginx, origin: Origin) -> None:
    """UB-PROXYNULLURI-admin: the admin warm path (admin.c) hands warm_one()
    an OPERATOR-SUPPLIED uri that is never byte-identical to the admin
    request's own r->uri/r->args, so it cannot take the r->valid_unparsed_uri
    INHERIT gate module.c already has for the internal warm paths (SWR
    background refresh, cache_turbo_store_head) -- see the UB-PROXYNULLURI
    comment in ngx_http_cache_turbo_module.c. Left unfixed, the warm
    subrequest keeps sr->valid_unparsed_uri == 0, and if that subrequest's
    proxy_pass has NO URI component (`proxy_pass http://host;`, no trailing
    slash/path -- exactly /shoff/'s shape, see nginx_config.py), nginx core's
    ngx_http_proxy_create_request() (ngx_http_proxy_module.c:1383) takes the
    else branch guarded ONLY by r->valid_location (always 1 for a subrequest)
    and reaches ngx_copy(dst, NULL, 0) == memcpy(NULL, ...) -- UB that a
    sanitizer build with halt_on_error=1 turns into a worker ABORT.

    /shoff/ is on zone `main`, the same zone /_cache administers, and already
    has a no-trailing-slash proxy_pass for an unrelated reason (P5-6 control,
    see its own comment) -- reused here rather than adding a new location,
    since its shape is exactly what this bug needs.

    Oracle: capture the worker PID set before the warm POST. A crash-and-
    respawn is the ONLY way this set changes here (nginx does not otherwise
    recycle workers mid-suite), so an unfixed build fails this assertion
    under the sanitizer job specifically -- a non-sanitizer build cannot
    detect the UB at all (it's silently well-defined memcpy(NULL, x, 0) in
    practice on glibc), so this test's own passing on a non-UBSan run is
    expected and uninformative; it earns its keep on the asan CI lane. The
    positive half (warm still actually reaches the origin and populates the
    entry) is asserted too, so a fix that merely swallows the crash without
    completing the warm would still fail this test.

    ng.worker_pids() is documented to return an empty set in single-process
    mode (there is no master/worker split to diff), so the PID-set assertion
    is skipped there -- same guard every other worker-crash oracle in this
    suite uses (see tune.py's keepalive-reuse and dirty-memcached tests). In
    single-process mode a sanitizer abort kills the one nginx process the
    harness is talking to, so the functional assertions around this block
    (the warm POST's own 200/warmed==1, the origin hit, and the HIT re-fetch
    below) are what would fail instead -- they remain the load-bearing
    oracle for that mode."""
    import json

    uri = "/shoff/warm-nouri-admin"
    tag = "warm-nouri-admin"
    before_workers = ng.worker_pids()
    base = origin.hits_for(tag)

    s, b, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST")
    assert s == 200, f"warm status {s}"
    assert json.loads(b)["warmed"] == 1, f"warmed count: {b}"

    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "warm subrequest never hit the origin (admin warm into a URI-less " \
        "proxy_pass did not complete)"

    if not ng.single_process:
        # give a crashed worker time to actually exit and the master time to
        # respawn its replacement before reading the PID set
        time.sleep(0.3)
        after_workers = ng.worker_pids()
        assert after_workers == before_workers, (
            "worker process set changed across the admin warm into a URI-less "
            "proxy_pass -- UB-PROXYNULLURI-admin: the worker ABORTED "
            f"(before={sorted(before_workers)}, after={sorted(after_workers)})")

    time.sleep(0.2)                     # let the store settle
    s2, _, h2 = fetch(ng.port, uri)
    assert s2 == 200
    assert h2.get("x-cache") == "HIT", \
        f"admin warm did not populate the cache (X-Cache={h2.get('x-cache')})"


def test_warm_multi(ng: Nginx, origin: Origin) -> None:
    """v3-3: a comma-separated ?url=a,b warms both; both HIT afterwards."""
    import json
    a, b_uri = "/c/warm-m1", "/c/warm-m2"
    base = origin.hits_for("warm-m")
    s, body, _ = fetch(ng.port, f"/_cache?url={a},{b_uri}", method="POST")
    assert s == 200, f"warm-multi status {s}"
    assert json.loads(body)["warmed"] == 2, f"warmed count: {body}"
    assert wait_for(lambda: origin.hits_for("warm-m") == base + 2), \
        "both warm subrequests never reached origin"
    time.sleep(0.2)
    after = origin.hits_for("warm-m")
    for u in (a, b_uri):
        _, _, h = fetch(ng.port, u)
        assert h.get("x-cache") == "HIT", f"{u} not warmed (X-Cache={h.get('x-cache')})"
    assert origin.hits_for("warm-m") == after, "a warmed GET still hit origin"


def test_warm_no_url(ng: Nginx) -> None:
    """v3-3: POST /_cache with no recognised arg is a 400 with a JSON error."""
    import json
    s, b, h = fetch(ng.port, "/_cache", method="POST")
    assert s == 400, f"no-arg admin POST returned {s}, expected 400"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert "error" in json.loads(b), f"expected an error body, got {b!r}"


def test_warm_max_bound_enforced(ng: Nginx, origin: Origin) -> None:
    """P5-2-p0: /_cache_wc sets cache_turbo_warm_max 3 on zone warmcapz. A
    request listing MORE than 3 URLs (?url=a,b,c,d,e) must report warmed=3,
    not 5, and the origin must see EXACTLY 3 hits, not 5 -- proving the cap
    is enforced on the actual fan-out, not just the reported count (a bug
    that fired every subrequest but capped only the JSON number would pass
    an assertion on `warmed` alone)."""
    tag = f"wc-{time.time()}"
    uris = [f"/wc/{tag}-{i}" for i in range(5)]
    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url={','.join(uris)}", method="POST")
    assert s == 200, f"warm-max status {s}: {body!r}"
    assert json.loads(body)["warmed"] == 3, f"warmed count: {body}"
    time.sleep(0.5)                     # let any (wrongly) extra subrequests land
    assert origin.hits_for(tag) == base + 3, \
        f"origin saw {origin.hits_for(tag) - base} hits, expected exactly 3"


def test_warm_url_file_populates(ng: Nginx, origin: Origin) -> None:
    """P5-2-p0: ?url_file=<path> drives warming from a file (one URL per
    line) instead of the inline query string, through the same parser/cap as
    ?url=. A well-formed 2-line file warms both entries exactly once."""
    tag = f"wcf-{time.time()}"
    a, b_uri = f"/wc/{tag}-a", f"/wc/{tag}-b"
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list.txt"
    list_path.write_text(f"{a}\n{b_uri}\n")

    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 200, f"warm url_file status {s}: {body!r}"
    assert json.loads(body)["warmed"] == 2, f"warmed count: {body}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 2), \
        "url_file warm subrequests never reached origin"
    time.sleep(0.2)
    after = origin.hits_for(tag)
    # /wc/ is cache_turbo_valid 60s deliberately: this assert must fail only
    # when the warm did not STORE, never because the runner took longer than
    # the freshness window to get here (a 1s TTL made this red on CI while
    # green locally -- the entry was correctly STALE, not missing).
    for u in (a, b_uri):
        _, _, h = fetch(ng.port, u)
        assert h.get("x-cache") == "HIT", f"{u} not warmed (X-Cache={h.get('x-cache')})"
    assert origin.hits_for(tag) == after, "a url_file-warmed GET still hit origin"

    # A URL NOT in the list must be untouched -- otherwise every assertion
    # above is also satisfied by a warm that ignored the file and warmed
    # something broader (or by /wc/ serving hits it never stored). This is
    # what makes the HIT assertions above discriminate the file-driven path
    # rather than merely observing that /wc/ caches at all.
    absent = f"/wc/{tag}-never-listed"
    _, _, h_absent = fetch(ng.port, absent)
    assert h_absent.get("x-cache") != "HIT", \
        f"{absent} was never in the url_file yet served X-Cache=HIT"


def test_warm_url_file_no_trailing_newline(ng: Nginx, origin: Origin) -> None:
    """ADMIN-WARM-ONEPAST: the line-length scan must handle a non-empty file
    whose final line reaches EOF with no trailing newline; the last URL still
    warms exactly once."""
    tag = f"wcf-tail-{time.time()}"
    uri = f"/wc/{tag}"
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-no-newline.txt"
    list_path.write_text(uri)

    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 200, f"warm url_file(no newline) status {s}: {body!r}"
    assert json.loads(body)["warmed"] == 1, f"warmed count: {body}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "no-newline url_file warm subrequest never reached origin"
    time.sleep(0.2)
    after = origin.hits_for(tag)
    _, _, h = fetch(ng.port, uri)
    assert h.get("x-cache") == "HIT", \
        f"{uri} not warmed from a no-newline url_file (X-Cache={h.get('x-cache')})"
    assert origin.hits_for(tag) == after, \
        "a no-newline url_file warm still hit the origin on first GET"


def test_warm_url_file_bound_enforced(ng: Nginx, origin: Origin) -> None:
    """P5-2-p0: the warm_max cap applies identically when the list comes
    from a file -- a 5-line file against warm_max 3 fires only 3 subrequests,
    same enforcement as the inline ?url= case."""
    tag = f"wcf-cap-{time.time()}"
    uris = [f"/wc/{tag}-{i}" for i in range(5)]
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-cap.txt"
    list_path.write_text("\n".join(uris) + "\n")

    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 200, f"warm url_file status {s}: {body!r}"
    assert json.loads(body)["warmed"] == 3, f"warmed count: {body}"
    time.sleep(0.5)
    assert origin.hits_for(tag) == base + 3, \
        f"origin saw {origin.hits_for(tag) - base} hits, expected exactly 3"


def _warm_listed(ng: Nginx, origin: Origin, name: str, data: bytes,
                 paths: list[str]) -> None:
    """Warm list file `data` and require one origin fetch of each of `paths`,
    no other fetch, and a HIT for each path afterwards."""
    tag = paths[0].split("/")[2].rsplit("-", 1)[0]
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / name
    list_path.write_bytes(data)

    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url_file={name}", method="POST")
    assert s == 200, f"warm url_file status {s}: {body!r}"
    assert json.loads(body)["warmed"] == len(paths), f"warmed count: {body}"
    assert wait_for(lambda: origin.hits_for(tag) >= base + len(paths)), \
        "url_file warm subrequests never reached origin"
    time.sleep(0.5)                     # let any (wrongly) extra subrequests land
    assert origin.hits_for(tag) == base + len(paths), \
        f"origin saw {origin.hits_for(tag) - base} hits, expected {len(paths)}"
    for u in paths:
        _, _, h = fetch(ng.port, u)
        assert h.get("x-cache") == "HIT", f"{u} not warmed (X-Cache={h.get('x-cache')})"
    assert origin.hits_for(tag) == base + len(paths), "a warmed GET hit origin"


def test_warm_url_file_comma_line(ng: Nginx, origin: Origin) -> None:
    """A comma is part of the path in a list file, also before a '/'."""
    tag = f"wcfc-{time.time()}"
    paths = [f"/wc/{tag}-1,2", f"/wc/{tag}-a,/wc/{tag}-b"]
    _warm_listed(ng, origin, "warm-list-comma.txt",
                 "".join(f"{u}\n" for u in paths).encode(), paths)


def test_warm_url_file_encoded_comma(ng: Nginx, origin: Origin) -> None:
    """%2C in a list line decodes into the path, one URL."""
    tag = f"wcfe-{time.time()}"
    uri = f"/wc/{tag}-1%2C2"
    _warm_listed(ng, origin, "warm-list-comma-enc.txt",
                 f"{uri}\n".encode(), [uri])


def test_warm_url_file_comma_crlf(ng: Nginx, origin: Origin) -> None:
    """CRLF line ends still separate, and the commas stay in each path."""
    tag = f"wcfr-{time.time()}"
    paths = [f"/wc/{tag}-1,2", f"/wc/{tag}-3,4"]
    _warm_listed(ng, origin, "warm-list-comma-crlf.txt",
                 "".join(f"{u}\r\n" for u in paths).encode(), paths)


def test_warm_url_query_comma_splits(ng: Nginx, origin: Origin) -> None:
    """In ?url= the comma stays a separator: two URLs, two origin fetches."""
    tag = f"wcq-{time.time()}"
    a, b_uri = f"/wc/{tag}-a", f"/wc/{tag}-b"
    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache_wc?url={a},{b_uri}", method="POST")
    assert s == 200, f"warm url status {s}: {body!r}"
    assert json.loads(body)["warmed"] == 2, f"warmed count: {body}"
    assert wait_for(lambda: origin.hits_for(tag) >= base + 2), \
        "?url= warm subrequests never reached origin"
    time.sleep(0.5)
    assert origin.hits_for(tag) == base + 2, \
        f"origin saw {origin.hits_for(tag) - base} hits, expected 2"
    for u in (a, b_uri):
        _, _, h = fetch(ng.port, u)
        assert h.get("x-cache") == "HIT", f"{u} not warmed (X-Cache={h.get('x-cache')})"
    assert origin.hits_for(tag) == base + 2, "a warmed GET hit origin"


def test_warm_url_file_empty(ng: Nginx, origin: Origin) -> None:
    """P5-2-p0: a zero-byte url_file is a legitimate "warm nothing" list, not
    an error -- must return a clean {"warmed":0}, HTTP 200, and never crash
    the worker. warm_read_file() must hand back a non-NULL 1-byte placeholder
    for the empty case rather than ngx_str_null()'s NULL data pointer: every
    downstream `data + len` computation (the line-length scan in warm_file,
    then `last = p + urls->len` in warm()) is `NULL + 0` if it does not,
    which is undefined behaviour in C (gcc UBSan passes it, clang UBSan
    aborts) -- exactly the kind of defect a 200-status assertion alone would
    miss, so this also checks the error log and a follow-up request."""
    tag = f"wcf-empty-{time.time()}"
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-empty.txt"
    list_path.write_bytes(b"")
    assert list_path.stat().st_size == 0

    base = origin.hits_for(tag)
    s, b, h = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 200, f"empty url_file status {s}: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert json.loads(b)["warmed"] == 0, f"empty url_file warmed something: {b}"
    time.sleep(0.2)
    assert origin.hits_for(tag) == base, "empty url_file reached the origin"

    # the worker must still be answering afterwards -- the actual
    # "did not crash/abort" oracle, not just this request's own status.
    s2, _, _ = fetch(ng.port, "/_cache_wc")
    assert s2 == 200, f"worker unresponsive after empty url_file (status {s2})"


def test_warm_url_file_missing(ng: Nginx) -> None:
    """P5-2-p0: a nonexistent url_file path is a clean 500 with a JSON error,
    never a crash and never a silently-empty warm (which would misreport
    success)."""
    s, b, h = fetch(ng.port, "/_cache_wc?url_file=does-not-exist",
                     method="POST")
    assert s == 500, f"missing url_file returned {s}, expected 500: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert "error" in json.loads(b), f"expected an error body, got {b!r}"


def test_warm_url_file_fifo_does_not_block_worker(ng: Nginx) -> None:
    """AUD30-ADMIN-OPEN-BLOCK: opening an operator-supplied FIFO must happen
    away from nginx's event loop and must itself be nonblocking.  Keep a
    delayed FIFO peer as a cleanup safety net: the pre-fix blocking open stalls
    the worker until that peer arrives, while the fixed path rejects the
    non-regular file immediately and keeps an ordinary admin request live."""
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    fifo_path = ng.root / "warm-lists" / "warm-list.fifo"
    fifo_path.unlink(missing_ok=True)
    os.mkfifo(fifo_path)

    def _delayed_fifo_peer() -> None:
        time.sleep(2.0 * sanitizer_time_scale())
        fd = os.open(fifo_path, os.O_RDWR | os.O_NONBLOCK)
        os.close(fd)

    def _timed_fifo_fetch():
        started = time.monotonic()
        result = fetch(
            ng.port, f"/_cache_wc?url_file={fifo_path.name}", None, "POST")
        return result, time.monotonic() - started

    peer = threading.Thread(target=_delayed_fifo_peer, daemon=True)
    peer.start()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fifo_request = pool.submit(_timed_fifo_fetch)
        time.sleep(0.1)
        started = time.monotonic()
        s2, _, _ = fetch(ng.port, "/_cache_wc")
        elapsed = time.monotonic() - started
        band = 1.0 * sanitizer_time_scale()
        assert s2 == 200, f"worker unresponsive during FIFO validation (status {s2})"
        assert elapsed < band, \
            f"FIFO path open blocked nginx's event loop for {elapsed:.2f}s"
        (s, b, h), fifo_elapsed = fifo_request.result(
            timeout=3.0 * sanitizer_time_scale())

    assert s == 500, f"FIFO url_file returned {s}, expected 500: {b!r}"
    assert fifo_elapsed < band, \
        f"FIFO validation blocked a thread-pool worker for {fifo_elapsed:.2f}s"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert "error" in json.loads(b), f"expected an error body, got {b!r}"


def test_warm_url_file_io_stages_run_off_event_loop(ng: Nginx) -> None:
    """AUD30-ADMIN-OPEN-BLOCK: TEST_FAULTS gates the wrappers immediately
    before open, fstat and read independently. Each request must stay pending
    while an unrelated request is served. Stage entry is signalled explicitly;
    removing .wait releases it. With ``--single-process``, an inline syscall
    stalls the control request until the bounded gate escape (and fails)."""
    (ng.root / "warm-lists").mkdir(exist_ok=True)

    for stage in ("open", "fstat", "read"):
        list_path = ng.root / "warm-lists" / f"warm-list.gate-{stage}"
        list_path.write_bytes(b"")
        entered = list_path.with_name(list_path.name + ".entered")
        wait = list_path.with_name(list_path.name + ".wait")
        entered.unlink(missing_ok=True)
        wait.write_bytes(b"")
        completion_timeout = 10.0 * sanitizer_time_scale()

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    delayed = pool.submit(
                        fetch, ng.port, f"/_cache_wc?url_file={list_path.name}",
                        method="POST", timeout=completion_timeout)
                    deadline = time.monotonic() + completion_timeout
                    while not entered.is_file() and not delayed.done() \
                            and time.monotonic() < deadline:
                        time.sleep(0.01)
                    assert entered.is_file(), \
                        f"TEST_FAULTS {stage} stage entry was not signalled"
                    assert not delayed.done(), \
                        f"TEST_FAULTS {stage} delay was not reached"

                    started = time.monotonic()
                    try:
                        s2, _, _ = fetch(ng.port, "/_cache_wc")
                    except TimeoutError:
                        # An inline gate can outlast the client's read ceiling.
                        # Let the existing status oracle name the blocked stage.
                        s2 = 0
                    elapsed = time.monotonic() - started
                    assert s2 == 200, \
                        f"worker unresponsive during delayed {stage} (status {s2})"
                    assert not delayed.done(), \
                        f"delayed {stage} completed before the control request"
                    assert elapsed < 1.0 * sanitizer_time_scale(), \
                        f"delayed {stage} blocked nginx's event loop for {elapsed:.2f}s"
                finally:
                    # Release before the executor joins, even on an assertion or
                    # network failure. Keep entry until completion to detect escape.
                    wait.unlink(missing_ok=True)
                s, b, _ = delayed.result(timeout=completion_timeout)
                assert entered.read_bytes() == b"1", \
                    f"TEST_FAULTS {stage} gate escaped before release"
        finally:
            entered.unlink(missing_ok=True)

        assert s == 200, f"delayed {stage} url_file returned {s}: {b!r}"
        assert json.loads(b)["warmed"] == 0, \
            f"empty delayed {stage} url_file warmed something: {b!r}"


def test_warm_url_file_oversize_rejected(ng: Nginx) -> None:
    """P5-2-p0: a url_file bigger than the WARM_FILE_MAX_SIZE bound (64 KiB)
    is rejected cleanly (500 + JSON error) rather than read into an unbounded
    allocation. One line's worth of garbage repeated well past the limit."""
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-oversize.txt"
    list_path.write_text(("/wc/oversize-line\n") * 6000)   # ~108 KB > 64 KiB cap
    assert list_path.stat().st_size > 64 * 1024

    s, b, h = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 500, f"oversize url_file returned {s}, expected 500: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert "error" in json.loads(b), f"expected an error body, got {b!r}"


def test_warm_url_file_overlong_line_rejected(ng: Nginx) -> None:
    """P5-2-p0: a single line (no embedded newline) longer than
    WARM_LINE_MAX_LEN (2048) is rejected cleanly rather than the whole
    (within-file-size-budget) buffer being scanned as one giant entry. Also
    covers the "no trailing newline at all" shape -- the file is one line
    with no terminator."""
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-longline.txt"
    list_path.write_text("/wc/" + "a" * 3000)   # no newline; single overlong line

    s, b, h = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s == 500, f"overlong-line url_file returned {s}, expected 500: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert "error" in json.loads(b), f"expected an error body, got {b!r}"


def test_warm_url_file_binary_no_crash(ng: Nginx, origin: Origin) -> None:
    """P5-2-p0: a binary blob (embedded NULs, no valid path structure) as
    url_file must not crash the worker and must not warm anything bogus --
    either a clean error, or a 200 with warmed=0 (every "line" fails the
    absolute-path/traversal checks the inline ?url= parser already applies,
    since url_file reuses that same parser)."""
    tag = f"wcf-bin-{time.time()}"
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_path = ng.root / "warm-lists" / "warm-list-binary.dat"
    list_path.write_bytes(bytes(range(256)) * 4)   # includes NUL, no newline

    base = origin.hits_for(tag)
    s, b, h = fetch(ng.port, f"/_cache_wc?url_file={list_path.name}", method="POST")
    assert s in (200, 500), f"binary url_file returned {s}: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    if s == 200:
        assert json.loads(b)["warmed"] == 0, f"binary garbage warmed something: {b}"
    time.sleep(0.2)
    assert origin.hits_for(tag) == base, "binary url_file reached the origin"

    # the worker must still be answering ordinary requests afterwards --
    # this is the actual "did not crash" oracle.
    s2, _, _ = fetch(ng.port, "/_cache_wc")
    assert s2 == 200, f"worker unresponsive after binary url_file (status {s2})"


# HG-URLFILE-CONFINE: ?url_file= is a local-file read capability, so it is
# confined to cache_turbo_warm_dir (root/warm-lists on /_cache_wc; unset on
# /_cache). Every refusal below plants a VALID list the base code would warm,
# so a refusal that regressed shows up as a warm (origin hit, 200), not just
# a different error code.
_URLFILE_CONFINE_BODY = (
    '{"error":"warm url_file: path must be relative to cache_turbo_warm_dir, '
    'without .. components, control bytes, malformed %-escapes, symlinks or '
    'hard links","complete":false}\n')


def _urlfile_confine_fixture(ng: Nginx, tag: str) -> tuple[pathlib.Path, str]:
    """A valid one-URL list OUTSIDE the warm dir (root/outside-<tag>.txt) and
    the warm-lists dir itself. Returns (warm dir, outside list name)."""
    lists = ng.root / "warm-lists"
    lists.mkdir(exist_ok=True)
    outside = ng.root / f"outside-{tag}.txt"
    outside.write_text(f"/wc/{tag}\n")
    return lists, outside.name


def _assert_urlfile_refused(ng: Nginx, origin: Origin, tag: str, arg: str,
                            body: str, log_line: str,
                            admin: str = "/_cache_wc") -> None:
    """POST ?url_file=<arg> (sent verbatim, already percent-encoded where the
    caller wants it) must answer 403 with exactly `body`, log `log_line` in
    this request's error-log window and fire no warm subrequest."""
    base = origin.hits_for(tag)
    log0 = _errlog_window_start(ng)
    s, b, h = fetch(ng.port, f"{admin}?url_file={arg}", method="POST")
    assert s == 403, f"url_file={arg!r} returned {s}, expected 403: {b!r}"
    assert "application/json" in h.get("content-type", ""), h.get("content-type")
    assert b == body, f"url_file={arg!r} body {b!r}"
    assert wait_for(lambda: log_line in _errlog_since(ng, log0)), \
        f"url_file={arg!r}: no error-log line {log_line!r}"
    time.sleep(0.2)
    assert origin.hits_for(tag) == base, f"url_file={arg!r} still warmed"


def _errlog_since(ng: Nginx, offset: int) -> str:
    log = ng.root / "logs" / "error.log"
    try:
        with log.open("rb") as fh:
            fh.seek(offset)
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


_AUDIT_TAG = "cache_turbo audit: "
_AUDIT_FIELDS = ("action", "method", "client", "count", "status")
_PURGED_FROM_REPLY = object()      # expected count = the reply's "purged"


def _audit_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if _AUDIT_TAG in ln]


def _audit_parse(line: str) -> dict[str, str]:
    """Split the fixed-order audit payload; anything after `status=` (the
    request context the default http log handler would append) or a missing
    or reordered field fails here, before any field is compared."""
    payload = line.split(_AUDIT_TAG, 1)[1].split(" ")
    keys = [kv.split("=", 1)[0] for kv in payload]
    assert tuple(keys) == _AUDIT_FIELDS, f"audit field order/shape: {line!r}"
    return dict(kv.split("=", 1) for kv in payload)


def _audit_request(ng: Nginx, path: str, method: str, marker: str,
                   want: dict[str, object], port: int | None = None,
                   log: pathlib.Path | None = None) -> tuple[int, str]:
    """Send one request carrying `marker` in a Cookie, an Authorization and a
    custom header (the caller also puts it into the query/key/tag/url/path),
    then require exactly one new audit line with the expected fields and none
    of the marker bytes. `port`/`log` select another server and its error log
    (default: the harness server and root/logs/error.log)."""
    log = log or ng.root / "logs" / "error.log"
    log0 = log.stat().st_size if log.exists() else 0

    def since() -> str:
        with log.open("rb") as fh:
            fh.seek(log0)
            return fh.read().decode("utf-8", "replace")

    s, b, _ = fetch(port or ng.port, path, method=method, headers={
        "Cookie": f"sid={marker}-cookie",
        "Authorization": f"Bearer {marker}-token",
        "X-Audit-Probe": f"{marker}-header",
    })
    assert wait_for(lambda: _audit_lines(since())), \
        f"{method} {path}: no audit line (status {s}, body {b!r})"
    time.sleep(0.3)        # a duplicate line would land in this window
    lines = _audit_lines(since())
    assert len(lines) == 1, f"{method} {path}: {len(lines)} audit lines: {lines!r}"
    assert marker not in lines[0], f"audit line leaks request bytes: {lines[0]!r}"
    got = _audit_parse(lines[0])
    expect = {"method": method, "client": "127.0.0.1", "status": str(s),
              **{k: str(v) for k, v in want.items()}}
    if want.get("count") is _PURGED_FROM_REPLY:
        expect["count"] = str(json.loads(b)["purged"])
    assert got == expect, f"{method} {path}: audit {got} != {expect}"
    return s, b


def test_admin_audit_log_lines(ng: Nginx, origin: Origin) -> None:
    """HG-FOR-CONTROL-AUDIT: every admin mutation and location PURGE writes
    exactly one NOTICE `cache_turbo audit:` line with action, method, client,
    count and the final status, and never the key, tag, url, url_file path,
    query, cookie, Authorization or any header. GET stats reads write none."""
    assert _errlog_level() in ("notice", "info", "debug"), \
        f"audit lines are NOTICE; harness error_log level {_errlog_level()!r}"
    mk = f"audmk{time.time_ns()}"
    (ng.root / "warm-lists").mkdir(exist_ok=True)
    list_name = f"{mk}-list.txt"
    (ng.root / "warm-lists" / list_name).write_text(
        f"/wc/{mk}-f1\n/wc/{mk}-f2\n")
    fetch(ng.port, f"/c/{mk}-key")                     # miss -> stored
    fetch(ng.port, f"/auditp/{mk}-p")                  # miss -> stored

    s, b = _audit_request(ng, f"/_cache?key=/c/{mk}-key&q={mk}", "POST", mk,
                          {"action": "purge_key", "count": 1})
    assert (s, json.loads(b)["purged"]) == (200, 1), b
    s, _ = _audit_request(ng, f"/_cache?tag={mk}-tag", "POST", mk,
                          {"action": "purge_tag", "count": 0})
    assert s == 400, s
    s, b = _audit_request(ng, f"/_cache?url=/c/{mk}-w1,/c/{mk}-w2&q={mk}",
                          "PUT", mk, {"action": "warm", "count": 2})
    assert (s, json.loads(b)["warmed"]) == (200, 2), b
    s, b = _audit_request(ng, f"/_cache_wc?url_file={list_name}", "POST", mk,
                          {"action": "warm_file", "count": 2})
    assert (s, json.loads(b)["warmed"]) == (200, 2), b
    s, _ = _audit_request(ng, f"/_cache_wc?url_file={mk}-missing", "POST", mk,
                          {"action": "warm_file", "count": 0})
    assert s == 500, s
    s, _ = _audit_request(ng, f"/_cache?action=autotune&value=1&q={mk}",
                          "POST", mk, {"action": "autotune", "count": 1})
    assert s == 200, s
    s, _ = _audit_request(ng, f"/_cache?action=autotune&value=1&format={mk}",
                          "POST", mk, {"action": "autotune", "count": 0})
    assert s == 400, s
    s, _ = _audit_request(ng, f"/_cache?nothing={mk}", "POST", mk,
                          {"action": "unknown", "count": 0})
    assert s == 400, s
    s, _ = _audit_request(ng, f"/_cache?q={mk}", "PATCH", mk,
                          {"action": "unknown", "count": 0, "method": "OTHER"})
    assert s == 405, s
    s, b = _audit_request(ng, f"/auditp/{mk}-p?q={mk}", "PURGE", mk,
                          {"action": "purge", "count": 1})
    assert (s, json.loads(b)["purged"]) == (200, 1), b
    # The zone holds at least this freshly stored entry, so the all-purge
    # drops >= 1; the audit count must equal the reply's "purged".
    fetch(ng.port, f"/c/{mk}-all")                     # miss -> stored
    s, b = _audit_request(ng, f"/_cache?all=1&q={mk}", "DELETE", mk,
                          {"action": "purge_all", "count": _PURGED_FROM_REPLY})
    assert s == 200 and json.loads(b)["purged"] >= 1, b

    # error_page rewrites r->method to GET before the request is freed; the
    # line keeps the method the client sent, with the final (405) status.
    s, b = _audit_request(ng, f"/_cache_auditep?q={mk}",
                          "PATCH", mk, {"action": "unknown", "count": 0,
                                        "method": "OTHER"})
    assert (s, b) == (405, "audit-error-page\n"), (s, b)
    # ACCESS-phase denials run before the admin content handler and the
    # PURGE precontent: armed in PREACCESS, logged as action=unknown.
    with _authn_server(ng, True) as (port, root):
        s, _ = _audit_request(ng, f"/_cache?key=/c/{mk}-k&q={mk}", "POST", mk,
                              {"action": "unknown", "count": 0},
                              port=port, log=root / "error.log")
        assert s == 401, s
    s, _ = _audit_request(ng, f"/auditpd/{mk}-d?q={mk}", "PURGE", mk,
                          {"action": "unknown", "count": 0})
    assert s == 403, s

    # The destination is fixed when the record is armed: the admin location
    # logs NOTICE to its own file, its error_page target logs only `error`
    # to another one. The line lands once in the admin file, nowhere else.
    logs = ng.root / "logs"
    other0 = {f: (logs / f).stat().st_size if (logs / f).exists() else 0
              for f in ("audit-other.log", "error.log")}
    s, b = _audit_request(ng, f"/_cache_auditlog?q={mk}",
                          "PATCH", mk, {"action": "unknown", "count": 0,
                                        "method": "OTHER"},
                          log=logs / "audit-admin.log")
    assert (s, b) == (405, "audit-error-page\n"), (s, b)
    for f, off in other0.items():
        with (logs / f).open("rb") as fh:
            fh.seek(off)
            moved = _audit_lines(fh.read().decode("utf-8", "replace"))
        assert moved == [], f"audit line also written to {f}: {moved!r}"

    # Synchronous auto-Vary invalidation: the base key holds nothing (the
    # entry lives under its variant key), the marker generation bump is the
    # one purged item, and the audit count equals the reply's.
    s, _, h = fetch(ng.port, f"/auditp/{mk}-v?v=al",
                    headers={"Accept-Language": "nl"})
    assert s == 200, (s, h)
    s, b = _audit_request(ng, f"/auditp/{mk}-v?q={mk}", "PURGE", mk,
                          {"action": "purge", "count": 1})
    assert (s, json.loads(b)["purged"]) == (200, 1), b

    # A warm subrequest that posted but whose later setup failed still runs:
    # the audit counts it, the reply's "warmed" does not (TEST_FAULTS-only).
    if ng.fault_injection:
        s, b = _audit_request(ng, f"/_cache_auditwf?url=/c/{mk}-wf1,/c/{mk}-wf2&q={mk}",
                              "POST", mk, {"action": "warm", "count": 2})
        assert (s, json.loads(b)["warmed"]) == (200, 0), b

    # Reads are not audited: plain stats, a stats GET that names mutation
    # arguments, and HEAD.
    log0 = _errlog_window_start(ng)
    for path, method in (("/_cache", "GET"), (f"/_cache?key={mk}", "GET"),
                         (f"/_cache?action=autotune&value=1&q={mk}", "GET"),
                         ("/_cache", "HEAD")):
        s, _, _ = fetch(ng.port, path, method=method)
        assert s == 200, f"{method} {path} -> {s}"
    fetch(ng.port, f"/c/{mk}-after")                   # a later request
    time.sleep(0.3)
    assert _audit_lines(_errlog_since(ng, log0)) == [], \
        "a GET/HEAD stats read wrote an audit line"


def test_warm_max_counts_posted_failures(ng: Nginx, origin: Origin) -> None:
    """HG-WARM-MAX-POSTED (TEST_FAULTS-only): a warm subrequest that posted but
    failed in later setup still runs, so it consumes the cache_turbo_warm_max
    budget. /_cache_wmpf (warm_max 2 + post-setup fault) given 4 URLs replies
    warmed=0, audits count=2 and the origin sees exactly 2 fetches, not 4.
    Control: /_cache_wmpc (warm_max 2, no fault) gives warmed=2, count=2 and 2
    origin fetches.
    HG-WARM-MAX-POSTED-MIXED-URLFILE: the same bound through ?url_file= with a
    list that interleaves pre-post rejects (relative, no leading '/', '..'
    segment, decoded NUL, raw space) BEFORE and BETWEEN valid URIs: the rejects
    never consume the budget, so the first two valid URIs (and only those) are
    posted: action=warm_file count=2, origin hits 2, warmed 0 (fault) / 2 (control)."""
    for loc, want_warmed in (("/_cache_wmpc", 2), ("/_cache_wmpf", 0)):
        tag = f"wmp{loc[-1]}-{time.time_ns()}"
        uris = [f"/c/{tag}-{i}" for i in range(4)]
        base = origin.hits_for(tag)
        s, b = _audit_request(ng, f"{loc}?url={','.join(uris)}&q={tag}",
                              "POST", tag, {"action": "warm", "count": 2})
        assert (s, json.loads(b)["warmed"]) == (200, want_warmed), (loc, s, b)
        assert wait_for(lambda t=tag, b0=base: origin.hits_for(t) >= b0 + 2), \
            f"{loc}: posted warm subrequests never reached origin"
        time.sleep(0.5)                 # let any (wrongly) extra posts land
        assert origin.hits_for(tag) == base + 2, \
            f"{loc}: origin saw {origin.hits_for(tag) - base} hits, expected 2"

    lists = ng.root / "warm-lists"
    lists.mkdir(exist_ok=True)
    for loc, want_warmed in (("/_cache_wmpc", 2), ("/_cache_wmpf", 0)):
        tag = f"wmu{loc[-1]}-{time.time_ns()}"
        entries = [f"rel-{tag}", f"/c/{tag}-0", "not/abs",
                   f"/c/{tag}/../x", f"/c/{tag}%00x", f"/c/{tag}-bad y",
                   f"/c/{tag}-1", f"/c/{tag}-2", f"/c/{tag}-3"]
        (lists / f"{tag}.txt").write_text("\n".join(entries) + "\n")
        base = origin.hits_for(tag)
        s, b = _audit_request(ng, f"{loc}?url_file={tag}.txt&q={tag}",
                              "POST", tag, {"action": "warm_file", "count": 2})
        assert (s, json.loads(b)["warmed"]) == (200, want_warmed), \
            (loc, "url_file", s, b)
        assert wait_for(lambda t=tag, b0=base: origin.hits_for(t) >= b0 + 2), \
            f"{loc} url_file: posted warm subrequests never reached origin"
        time.sleep(0.5)
        assert origin.hits_for(tag) == base + 2, \
            f"{loc} url_file: origin saw {origin.hits_for(tag) - base} hits, expected 2"
        for i, want in enumerate((1, 1, 0, 0)):
            got = origin.hits_for(f"{tag}-{i}")
            assert got == want, \
                f"{loc} url_file: {tag}-{i} fetched {got}x, expected {want}"


def test_warm_url_file_disabled_without_warm_dir(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-CONFINE: /_cache sets no cache_turbo_warm_dir, so ?url_file=
    is refused before any filesystem access: 403, the exact disabled body and
    one error-log line, even for a valid list inside root/warm-lists that
    /_cache_wc would warm (positive control below)."""
    tag = f"wcf-unset-{time.time()}"
    lists, _ = _urlfile_confine_fixture(ng, tag)
    (lists / f"{tag}.txt").write_text(f"/wc/{tag}\n")
    for arg in (f"{tag}.txt", str(lists / f"{tag}.txt")):
        _assert_urlfile_refused(
            ng, origin, tag, arg,
            '{"error":"warm url_file: disabled (cache_turbo_warm_dir not set)",'
            '"complete":false}\n',
            "warm url_file refused: cache_turbo_warm_dir is not set",
            admin="/_cache")

    # control: the same file through the location that sets the dir warms.
    base = origin.hits_for(tag)
    s, b, _ = fetch(ng.port, f"/_cache_wc?url_file={tag}.txt", method="POST")
    assert s == 200 and json.loads(b)["warmed"] == 1, f"control: {s} {b!r}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "control warm never reached origin"


def test_warm_url_file_rejects_absolute_and_malformed(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-CONFINE: an absolute path (outside or even inside the dir),
    an empty path or component, and NUL/control bytes (raw or %-encoded) are
    refused lexically with 403 before any open. HG-URLFILE-FOLLOWUP: a '%'
    not followed by two hex digits is refused before decoding; nginx's
    decoder would drop it, so each such case below would otherwise alias an
    existing valid list ("<tag>.txt%" -> "<tag>.txt", "%zz<tag>.txt" ->
    "zz<tag>.txt") and warm. A well-formed escape still decodes and warms."""
    tag = f"wcf-abs-{time.time()}"
    lists, outside = _urlfile_confine_fixture(ng, tag)
    (lists / f"{tag}.txt").write_text(f"/wc/{tag}\n")
    (lists / f"zz{tag}.txt").write_text(f"/wc/{tag}\n")
    cases = {
        str(ng.root / outside): "absolute path",
        str(lists / f"{tag}.txt"): "absolute path",
        f"%2F{tag}.txt": "absolute path",
        f"sub//{tag}.txt": "empty path component",
        f"{tag}.txt/": "empty path component",
        f"{tag}.txt%00": "control byte in path",
        f"{tag}%01.txt": "control byte in path",
        f"{tag}.txt%0A": "control byte in path",
        f"{tag}.txt%": "malformed percent escape",
        f"{tag}.txt%4": "malformed percent escape",
        f"{tag}.txt%4z": "malformed percent escape",
        f"{tag}%2G.txt": "malformed percent escape",
        f"%zz{tag}.txt": "malformed percent escape",
    }
    for arg, why in cases.items():
        _assert_urlfile_refused(ng, origin, tag, arg, _URLFILE_CONFINE_BODY,
                                f"warm url_file refused: {why}")
    # an empty argument is a bad request before any path check
    s, b, _ = fetch(ng.port, "/_cache_wc?url_file=", method="POST")
    assert (s, json.loads(b)["error"]) == (400, "invalid url_file: empty"), b

    # control: complete escapes (a digit pair and a lowercase hex letter)
    # decode to "<tag>.txt" and warm.
    base = origin.hits_for(tag)
    arg = f"%{ord(tag[0]):02x}{tag[1:]}%2etxt"
    s, b, _ = fetch(ng.port, f"/_cache_wc?url_file={arg}", method="POST")
    assert s == 200 and json.loads(b)["warmed"] == 1, f"control {arg!r}: {s} {b!r}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        f"control {arg!r} never reached origin"


def test_warm_url_file_rejects_traversal(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-CONFINE: a ".." component is refused whether sent plain or
    percent-encoded (%2e%2e, %2f): the argument is decoded once and the
    decoded bytes are checked. A double-encoded %252e%252e decodes to the
    literal name "%2e%2e%2f...", one component that does not exist inside
    the dir, so it cannot climb either (no warm, not 200)."""
    tag = f"wcf-dotdot-{time.time()}"
    lists, outside = _urlfile_confine_fixture(ng, tag)
    (lists / "sub").mkdir(exist_ok=True)
    for arg in (f"../{outside}", f"sub/../../{outside}", f"%2e%2e/{outside}",
                f"%2E%2E%2F{outside}", f"..%2f{outside}", "..",
                f"sub/%2e%2e/../{outside}"):
        _assert_urlfile_refused(ng, origin, tag, arg, _URLFILE_CONFINE_BODY,
                                'warm url_file refused: ".." path component')

    base = origin.hits_for(tag)
    s, b, _ = fetch(ng.port, f"/_cache_wc?url_file=%252e%252e%252f{outside}",
                    method="POST")
    assert s == 500, f"double-encoded traversal returned {s}: {b!r}"
    time.sleep(0.2)
    assert origin.hits_for(tag) == base, "double-encoded traversal warmed"


def test_warm_url_file_rejects_symlinks(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-CONFINE: the file is opened component by component with
    O_NOFOLLOW, so a symlink is refused wherever it sits: as the final
    component (pointing outside, and even pointing at an in-dir list) and as
    an intermediate directory pointing outside. A real subdirectory still
    works (control: the walk itself is not what refuses)."""
    tag = f"wcf-link-{time.time()}"
    lists, outside = _urlfile_confine_fixture(ng, tag)
    inside = lists / f"{tag}-inside.txt"
    inside.write_text(f"/wc/{tag}\n")
    final_out = lists / f"{tag}-out.lnk"
    final_in = lists / f"{tag}-in.lnk"
    dir_out = lists / f"{tag}-dir.lnk"
    for link, target in ((final_out, ng.root / outside), (final_in, inside),
                         (dir_out, ng.root)):
        link.unlink(missing_ok=True)
        link.symlink_to(target)
    for arg in (final_out.name, final_in.name, f"{dir_out.name}/{outside}"):
        _assert_urlfile_refused(ng, origin, tag, arg, _URLFILE_CONFINE_BODY,
                                "warm url_file refused: symlink in path")

    # control: a nested real directory walks and warms.
    sub = lists / f"{tag}-real"
    sub.mkdir(exist_ok=True)
    (sub / "list.txt").write_text(f"/wc/{tag}\n")
    base = origin.hits_for(tag)
    s, b, _ = fetch(ng.port, f"/_cache_wc?url_file={sub.name}/list.txt",
                    method="POST")
    assert s == 200 and json.loads(b)["warmed"] == 1, f"control: {s} {b!r}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "nested in-dir url_file never reached origin"


def test_warm_url_file_rejects_hardlink(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-HARDLINK-OWNER: the walk confines the name, not the inode.
    A hard link inside the dir to a list outside it is refused with 403 and
    an error-log line (no read, no warm), and so is any file whose link count
    is not 1, even when every name sits inside the dir. A single-link list
    in the same dir still warms (control: the refusal is the link count)."""
    tag = f"wcf-hlink-{time.time()}"
    lists, outside = _urlfile_confine_fixture(ng, tag)
    out_link = lists / f"{tag}-out.hl"
    in_target = lists / f"{tag}-in-target.txt"
    in_target.write_text(f"/wc/{tag}\n")
    in_link = lists / f"{tag}-in.hl"
    for link, target in ((out_link, ng.root / outside), (in_link, in_target)):
        link.unlink(missing_ok=True)
        os.link(target, link)
    assert out_link.stat().st_nlink == 2 and in_target.stat().st_nlink == 2
    for arg in (out_link.name, in_link.name, in_target.name):
        _assert_urlfile_refused(
            ng, origin, tag, arg, _URLFILE_CONFINE_BODY,
            "warm url_file refused: file link count is not 1 (hard link)")

    single = lists / f"{tag}-single.txt"
    single.write_text(f"/wc/{tag}\n")
    assert single.stat().st_nlink == 1
    base = origin.hits_for(tag)
    s, b, _ = fetch(ng.port, f"/_cache_wc?url_file={single.name}", method="POST")
    assert s == 200 and json.loads(b)["warmed"] == 1, f"control: {s} {b!r}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "single-link url_file never reached origin"


def test_warm_url_file_warm_dir_loop_runtime(ng: Nginx, origin: Origin) -> None:
    """HG-URLFILE-WARMDIR-LOOP-RUNTIME: nginx -t accepts a cache_turbo_warm_dir
    that is a symlink loop (repairable on disk); at request time the dir open
    fails, so ?url_file= answers a JSON 500, logs `failed at open` and fires
    no warm fetch. Without a reload, replacing the loop by a real dir makes the
    same call warm (control: the loop, not the location, caused the 500)."""
    tag = f"wcf-loop-{time.time()}"
    loop = ng.root / "warm-loop"
    shutil.rmtree(loop, ignore_errors=True)
    loop.unlink(missing_ok=True)
    try:
        loop.symlink_to(loop.name)
        base = origin.hits_for(tag)
        log0 = _errlog_window_start(ng)
        s, b, h = fetch(ng.port, "/_cache_wloop?url_file=list.txt",
                        method="POST")
        assert s == 500, f"looped warm_dir returned {s}, expected 500: {b!r}"
        assert "application/json" in h.get("content-type", ""), \
            h.get("content-type")
        assert "error" in json.loads(b), f"expected an error body, got {b!r}"
        assert wait_for(lambda: "failed at open" in _errlog_since(ng, log0)), \
            "no `failed at open` error-log line for the looped warm_dir"
        time.sleep(0.2)
        assert origin.hits_for(tag) == base, "looped warm_dir still warmed"

        # control: repair on disk, no reload -> the same request warms.
        loop.unlink()
        loop.mkdir()
        (loop / "list.txt").write_text(f"/wc/{tag}\n")
        s, b, _ = fetch(ng.port, "/_cache_wloop?url_file=list.txt",
                        method="POST")
        assert s == 200 and json.loads(b)["warmed"] == 1, f"control: {s} {b!r}"
        assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
            "repaired warm_dir url_file never reached origin"
        time.sleep(0.2)
        assert origin.hits_for(tag) == base + 1, "repaired warm fetched twice"
    finally:
        if loop.is_symlink():
            loop.unlink()
        else:
            shutil.rmtree(loop, ignore_errors=True)


def test_warm_dir_config_check(ng: Nginx) -> None:
    """HG-URLFILE-CONFINE: cache_turbo_warm_dir naming an existing
    non-directory fails nginx -t; a duplicate fails; a missing directory is
    accepted (like root/alias, it is opened per request). HG-URLFILE-FOLLOWUP:
    a path whose stat fails with ENOTDIR (a trailing slash after a regular
    file, or a component below one) fails nginx -t as well.
    HG-URLFILE-WARMDIR-ENAMETOOLONG: so does one whose stat fails with
    ENAMETOOLONG (a component over NAME_MAX), while a symlink loop (ELOOP,
    repairable on disk) stays accepted."""
    anchor = "cache_turbo_warm_dir warm-lists;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1, ng.redis_port,
        ng.redis_auth_port, ng.redis_password, ng.redis_tls_port,
        ng.redis_tls_ca, ng.memcached_port), \
        f"test fixture missing anchor {anchor!r}"
    regular = ng.root / "warm-dir-is-a-file"
    regular.write_text("")

    r = _config_test_result(ng, lambda c: c.replace(
        anchor, f"cache_turbo_warm_dir {regular};", 1))
    assert r.returncode != 0, f"non-directory warm_dir accepted:\n{r.stdout}"
    assert "is not a directory" in r.stdout, r.stdout

    for bad in (f"{regular}/", f"{regular}/sub"):
        r = _config_test_result(ng, lambda c, bad=bad: c.replace(
            anchor, f"cache_turbo_warm_dir {bad};", 1))
        assert r.returncode != 0, f"warm_dir {bad!r} accepted:\n{r.stdout}"
        assert "is not a directory" in r.stdout, r.stdout

    r = _config_test_result(ng, lambda c: c.replace(
        anchor, anchor + " " + anchor, 1))
    assert r.returncode != 0, f"duplicate warm_dir accepted:\n{r.stdout}"
    assert "is duplicate" in r.stdout, r.stdout

    r = _config_test_result(ng, lambda c: c.replace(
        anchor, f"cache_turbo_warm_dir {ng.root / 'no-such-warm-dir'};", 1))
    assert r.returncode == 0, f"missing warm_dir rejected:\n{r.stdout}"

    long_name = ng.root / ("a" * 256)
    r = _config_test_result(ng, lambda c: c.replace(
        anchor, f"cache_turbo_warm_dir {long_name};", 1))
    assert r.returncode != 0, f"over-long warm_dir accepted:\n{r.stdout}"
    assert "name too long" in r.stdout, r.stdout

    loop = ng.root / "warm-dir-loop"
    if not loop.is_symlink():
        loop.symlink_to(loop.name)
    try:
        r = _config_test_result(ng, lambda c: c.replace(
            anchor, f"cache_turbo_warm_dir {loop}/;", 1))
    finally:
        loop.unlink()
    assert r.returncode == 0, f"symlink-loop warm_dir rejected:\n{r.stdout}"


_WS_URL_ERR = 'cache_turbo_warm_sitemap: bad URL "{v}": {why}'
_WS_HOST_ERR = ('cache_turbo_warm_sitemap: host "{h}" is not a server_name of '
                'this server block; only a literal server_name of this server '
                'block is allowed (wildcard and regex names never match)')
_WS_PATH_ERR = ('cache_turbo_warm_sitemap: bad path "{v}": {why}; expected a '
                'file path relative to cache_turbo_warm_dir or a same-host '
                'http:// or https:// URL')
_WS_NODIR_ERR = ('cache_turbo_warm_sitemap: path "{v}" is relative to '
                 'cache_turbo_warm_dir, which is not set here')
_WS_NOLIT_ERR = ('cache_turbo_warm_sitemap: path "{v}" needs a literal '
                 'server_name in this server block (wildcard, regex and empty '
                 'names are never a crawl host)')


def _ws_servers(ng: Nginx, *inners: str):
    """WS-DIRECTIVES: a mutator that inserts one extra server block per inner
    body (same listen as the fixture server; nginx -t binds nothing) ahead of
    the fixture server, so each case owns its server_name list."""
    anchor = f"    server {{\n        listen 127.0.0.1:{ng.port};"
    blocks = "".join(
        f"    server {{\n        listen 127.0.0.1:{ng.port};\n{inner}\n"
        f"        location / {{ return 204; }}\n    }}\n"
        for inner in inners)

    def mutate(cfg: str) -> str:
        assert anchor in cfg, f"test fixture missing anchor {anchor!r}"
        return cfg.replace(anchor, blocks + anchor, 1)
    return mutate


def _ws_accepts(ng: Nginx, what: str, *lines: str) -> None:
    """nginx -t passes with one extra server block holding `lines`."""
    r = _config_test_result(ng, _ws_servers(ng, "\n".join(lines)))
    assert r.returncode == 0, f"{what} was rejected:\n{r.stdout}"


def _ws_refuses(ng: Nginx, what: str, needle: str, *lines: str,
                servers: tuple[str, ...] = ()) -> None:
    """nginx -t fails with `needle` in its output; `lines` form one extra
    server block, `servers` (when given) one block per entry instead."""
    r = _config_test_result(
        ng, _ws_servers(ng, *(servers or ("\n".join(lines),))))
    assert r.returncode != 0, f"{what} was accepted by nginx -t:\n{r.stdout}"
    assert needle in r.stdout, \
        f"missing/odd diagnostic for {what}; want {needle!r}:\n{r.stdout}"


def _ws_line(directive: str, value: str) -> str:
    return f"        {directive} {value};"


_WS_SN = "        server_name good.example www.good.example;"


def test_warm_sitemap_url_host_config(ng: Nginx) -> None:
    """WS-DIRECTIVES (SSRF guard): a cache_turbo_warm_sitemap URL is accepted
    only when its host equals, ASCII case-insensitively, one literal
    server_name of the SAME server block, judged after the whole block is
    parsed (server_name may follow the directive). Wildcard, leading-dot and
    regex server_names never match; an IP host needs a literal IP
    server_name; another server block's names never count. Each refusal
    asserts the exact diagnostic."""
    sm = "cache_turbo_warm_sitemap"
    r = _config_test_result(ng, lambda c: c, expect_unchanged=True)
    assert r.returncode == 0, f"pristine config fails nginx -t:\n{r.stdout}"

    _ws_accepts(ng, "same-host URL with server_name after the directive",
                _ws_line(sm, "http://good.example/sitemap.xml"), _WS_SN)
    _ws_accepts(ng, "https URL with explicit port and query",
                _WS_SN, _ws_line(
                    sm, "https://www.good.example:8443/sitemap.xml?page=1"))
    _ws_accepts(ng, "mixed-case scheme and host vs mixed-case server_name",
                "        server_name Good.Example;",
                _ws_line(sm, "HTTPS://GOOD.example/s.xml"))
    _ws_accepts(ng, "location-level URL inheriting the server_name",
                _WS_SN, "        location /ws {\n    "
                + _ws_line(sm, "http://good.example/s.xml") + "\n        }")
    _ws_accepts(ng, "IP host equal to a literal IP server_name",
                "        server_name 127.0.0.1;",
                _ws_line(sm, "http://127.0.0.1:1/s.xml"))
    _ws_accepts(ng, "port 65535 boundary",
                _WS_SN, _ws_line(sm, "http://good.example:65535/s.xml"))

    cases = (
        ("foreign host", "evil.example", (_WS_SN,
         _ws_line(sm, "http://evil.example/sitemap.xml"))),
        ("IP host not in server_name", "127.0.0.1", (_WS_SN,
         _ws_line(sm, "http://127.0.0.1/sitemap.xml"))),
        ("host matching only a wildcard server_name", "www.good.example", (
         "        server_name *.good.example .good.example;",
         _ws_line(sm, "http://www.good.example/s.xml"))),
        ("leading-dot host vs a leading-dot server_name", ".good.example", (
         "        server_name .good.example;",
         _ws_line(sm, "http://.good.example/s.xml"))),
        ("host matching only a regex server_name", "good", (
         "        server_name ~good ~^good$;",
         _ws_line(sm, "http://good/s.xml"))),
        ("location-level foreign host", "evil.example", (_WS_SN,
         "        location /ws {\n    "
         + _ws_line(sm, "http://evil.example/s.xml") + "\n        }")),
    )
    for what, host, lines in cases:
        _ws_refuses(ng, what, _WS_HOST_ERR.format(h=host), *lines)

    _ws_refuses(ng, "host that is only another server block's server_name",
                _WS_HOST_ERR.format(h="other.example"), servers=(
                    "        server_name other.example;",
                    _WS_SN + "\n" + _ws_line(sm, "http://other.example/s.xml")))


_WS_URL_REFUSALS = (
    ("http://good.example@evil.example/", 'userinfo ("@") is not allowed'),
    ("http://good.example:80@evil.example/", 'userinfo ("@") is not allowed'),
    ("http://evil.example#good.example", 'fragment ("#") is not allowed'),
    ("http://evil.example/#@good.example", 'fragment ("#") is not allowed'),
    ("ftp://good.example/", "only http:// and https:// URLs are allowed"),
    ("http:/good.example/x", "only http:// and https:// URLs are allowed"),
    ("file:sitemap.xml", "only http:// and https:// URLs are allowed"),
    ("//good.example/x",
     "scheme-relative URL is not allowed; use http:// or https://"),
    ("http://good.example", 'path must start with "/" after the host'),
    ("http://good.example?x=1", 'path must start with "/" after the host'),
    ("http://good.example:0/", "port must be 1-65535"),
    ("http://good.example:65536/", "port must be 1-65535"),
    ("http://good.example:80x/", "port must be 1-65535"),
    ("http://good.example:/x", "port must be 1-65535"),
    ("http://[::1]/", "IP literals in brackets are not allowed"),
    ("http://go%6fd.example/", '"%" in the host is not allowed'),
    ("http://good.example./x", 'trailing "." in host'),
    ("http:///x", "empty host"),
    ("http://go_od.example/x",
     'host may contain only letters, digits, "." and "-"'),
    (r"http://good.example\evil/x", "backslash, whitespace or control byte"),
)


def test_warm_sitemap_url_syntax_refused(ng: Nginx) -> None:
    """WS-DIRECTIVES: malformed or smuggling URLs are refused by the directive
    handler with a diagnostic naming the value and the reason, even when the
    smuggled host is a declared server_name (userinfo, fragment and
    port tricks must never reach the host comparison), and a path the warm
    fetch would refuse at every crawl (over 2048 bytes, a byte outside
    0x21..0x7e) fails nginx -t too."""
    for value, why in _WS_URL_REFUSALS:
        _ws_refuses(ng, f"sitemap {value!r}",
                    _WS_URL_ERR.format(v=value, why=why),
                    _WS_SN, _ws_line("cache_turbo_warm_sitemap", value))

    quoted = '"http://good.example/a b.xml"'
    _ws_refuses(ng, "URL with whitespace",
                _WS_URL_ERR.format(v="http://good.example/a b.xml",
                                   why="backslash, whitespace or control byte"),
                _WS_SN, _ws_line("cache_turbo_warm_sitemap", quoted))

    # WS-SITEMAP-URL-CONF-PARITY: nginx -t refuses exactly the paths the warm
    # fetch would refuse at every crawl (fetch_uri_ok): over 2048 bytes or a
    # byte outside 0x21..0x7e. Exactly 2048 bytes from "!" to "~" loads.
    sm = "cache_turbo_warm_sitemap"
    edge = "/!" + "a" * 2045 + "~"
    assert len(edge) == 2048
    _ws_accepts(ng, "2048-byte sitemap URL path from 0x21 to 0x7e", _WS_SN,
                _ws_line(sm, f"http://good.example{edge}"))
    # The whole message is cut at nginx's 1024-byte conf error buffer, so
    # only the start of the value is visible for an overlong path.
    _ws_refuses(ng, "2049-byte sitemap URL path",
                'cache_turbo_warm_sitemap: bad URL "http://good.example/!aaaa',
                _WS_SN, _ws_line(sm, f"http://good.example{edge}x"))
    # nginx.conf is written as ASCII; the raw UTF-8 bytes go in an include.
    why = "path is over 2048 bytes or has a byte outside 0x21..0x7e"
    raw = ng.root.parent / "ws-url-parity.conf"
    try:
        for value in ("http://good.example/\u00e9t\u00e9.xml",
                      "http://good.example/s.xml?q=\u00e9"):
            raw.write_bytes(f"{sm} {value};\n".encode("utf-8"))
            _ws_refuses(ng, f"non-ASCII sitemap URL {value!r}",
                        _WS_URL_ERR.format(v=value, why=why),
                        _WS_SN, f"        include {raw};")
    finally:
        raw.unlink(missing_ok=True)

    _ws_refuses(ng, "duplicate cache_turbo_warm_sitemap",
                '"cache_turbo_warm_sitemap" directive is duplicate',
                _WS_SN, _ws_line("cache_turbo_warm_sitemap",
                                 "http://good.example/a.xml"),
                _ws_line("cache_turbo_warm_sitemap",
                         "http://good.example/b.xml"))


def test_warm_sitemap_path_config(ng: Nginx) -> None:
    """WS-DIRECTIVES: a non-URL cache_turbo_warm_sitemap value is a file path
    confined like ?url_file=: relative to the effective cache_turbo_warm_dir
    (which may be declared after the directive, but must be set), judged by
    the same lexical check. An absolute value tells the user both accepted
    forms, since /sitemap.xml is the likely mistake. WS-PATH-HOST-LITERAL:
    its <loc> hosts are the block's literal server_names, so a block with
    none (only regex, wildcard, leading-dot or empty names, or no
    server_name at all) fails nginx -t; non-literal names next to a literal
    one are ignored."""
    sm, wd = "cache_turbo_warm_sitemap", "cache_turbo_warm_dir"
    _ws_accepts(ng, "relative path with warm_dir set after the directive",
                _ws_line(sm, "sitemap.xml"), _ws_line(wd, "warm-lists"),
                _WS_SN)
    _ws_accepts(ng, "nested relative path, location inherits warm_dir",
                _WS_SN, _ws_line(wd, "warm-lists"), "        location /ws {\n    "
                + _ws_line(sm, "maps/sitemap.xml") + "\n        }")
    _ws_accepts(ng, "one literal name after regex, wildcard and dot names",
                "        server_name ~^re[0-9]+$ *.wild.example "
                ".dot.example good.example;",
                _ws_line(wd, "warm-lists"), _ws_line(sm, "sitemap.xml"))
    nolit = (
        ("regex-only server_name", "        server_name ~^re[0-9]+$ ~good;"),
        ("wildcard and leading-dot only server_name",
         "        server_name *.wild.example .dot.example;"),
        ("empty server_name", '        server_name "";'),
        ("no server_name", ""),
    )
    for what, names in nolit:
        _ws_refuses(ng, f"path form, {what}",
                    _WS_NOLIT_ERR.format(v="sitemap.xml"), names,
                    _ws_line(wd, "warm-lists"), _ws_line(sm, "sitemap.xml"))
    _ws_refuses(ng, "location-level path form, regex-only server_name",
                _WS_NOLIT_ERR.format(v="maps/s.xml"),
                "        server_name ~^re[0-9]+$;", _ws_line(wd, "warm-lists"),
                "        location /ws {\n    "
                + _ws_line(sm, "maps/s.xml") + "\n        }")

    _ws_refuses(ng, "path form without warm_dir",
                _WS_NODIR_ERR.format(v="sitemap.xml"),
                _ws_line(sm, "sitemap.xml"))
    cases = (
        ("/sitemap.xml", "/sitemap.xml", "absolute path"),
        ("../x.xml", "../x.xml", '".." path component'),
        ("maps/../../x.xml", "maps/../../x.xml", '".." path component'),
        ("maps//x.xml", "maps//x.xml", "empty path component"),
        ('"maps\\tx.xml"', "maps\tx.xml", "control byte in path"),
    )
    for raw, shown, why in cases:
        _ws_refuses(ng, f"sitemap path {raw!r}",
                    _WS_PATH_ERR.format(v=shown, why=why),
                    _ws_line(wd, "warm-lists"), _ws_line(sm, raw))


def test_warm_sitemap_long_value_reason_visible(ng: Nginx) -> None:
    """WS-CONF-ERR-ECHO-CAP: a bad cache_turbo_warm_sitemap value of about
    2000 bytes keeps its refusal reason in nginx -t output. nginx caps a
    config error at 1024 bytes, so the echoed value is cut to its first 128
    bytes plus "..." and the reason follows it intact."""
    sm, wd = "cache_turbo_warm_sitemap", "cache_turbo_warm_dir"
    value = "x" * 2000 + "/../x.xml"
    shown = "x" * 128 + "..."
    _ws_refuses(ng, "2000-byte path with a '..' component",
                f'bad path "{shown}": ".." path component; expected a ',
                _ws_line(wd, "warm-lists"), _ws_line(sm, value))


def test_warm_interval_rate_config(ng: Nginx) -> None:
    """WS-DIRECTIVES: cache_turbo_warm_interval takes an nginx time (0 = crawl
    only after start/reload); cache_turbo_warm_rate a positive request/s cap
    up to the ceiling. Both are accepted without a sitemap. Bad values,
    negatives, 0 rate, over-ceiling and duplicates fail nginx -t naming the
    value."""
    iv, rt = "cache_turbo_warm_interval", "cache_turbo_warm_rate"
    for good in ("0", "1h", "90"):
        _ws_accepts(ng, f"{iv} {good}", _ws_line(iv, good))
    for good in ("1", "1000"):
        _ws_accepts(ng, f"{rt} {good}", _ws_line(rt, good))
    _ws_accepts(ng, "interval and rate in a location",
                "        location /ws {\n    " + _ws_line(iv, "10m")
                + "\n    " + _ws_line(rt, "5") + "\n        }")

    for bad in ("-1", "abc"):
        _ws_refuses(ng, f"{iv} {bad}",
                    f'{iv}: bad value "{bad}": expected a time such as 0, '
                    '30m or 1h', _ws_line(iv, bad))
    for bad in ("0", "-1", "abc"):
        _ws_refuses(ng, f"{rt} {bad}",
                    f'{rt}: bad value "{bad}": expected a positive integer',
                    _ws_line(rt, bad))
    _ws_refuses(ng, f"{rt} 1001", f'{rt}: "1001" exceeds the maximum of 1000',
                _ws_line(rt, "1001"))
    for name, a, b in ((iv, "1h", "2h"), (rt, "1", "2")):
        _ws_refuses(ng, f"duplicate {name}", f'"{name}" directive is duplicate',
                    _ws_line(name, a), _ws_line(name, b))


_WF_UA = "cache-turbo-warm (ngx_http_cache_turbo_module)"
_WF_NOTICE = re.compile(
    r"cache_turbo test warm fetch: server=(\S+) mode=(sitemap|page) "
    r"outcome=(\S+) status=(\d+) bytes=(\d+) crc32=([0-9a-f]{8}|-) "
    r"crawl=(ok|skipped|-)")
_WF_CAP = 10 * 1024 * 1024


class _WfOrigin:
    """WS-FETCH: recording origin for the warm fetch client tests. Routes by
    path; a path with a hold event parks its handler until the test sets it."""

    def __init__(self, port: int, *, held_bodies: dict[str, bytes] | None = None) -> None:
        import http.server

        bodies = held_bodies or {}
        self.records: list[tuple[str, dict]] = []
        self.holds = {name: threading.Event() for name in
                      ("cl-over", "timeout", "abort", *bodies)}
        self.lock = threading.Lock()
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args):
                pass

            def _send(self, status, body, length=True, extra=()):
                self.send_response(status)
                if length:
                    self.send_header("Content-Length", str(len(body)))
                for key, value in extra:
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                with owner.lock:
                    owner.records.append(
                        (self.path, {k.lower(): v for k, v in self.headers.items()}))
                try:
                    self._route()
                except OSError:
                    pass

            def _route(self):
                path = self.path
                if path in bodies:
                    if owner.holds[path].wait(55):
                        self._send(200, bodies[path])
                    else:
                        self._send(503, b"test did not release sitemap")
                elif path in ("/ok", "/page-ok", "/wild", "/anon-fetch",
                            "/client", "/probe", "/page-tls", "/ip", "/gate",
                            "/rej"):
                    self._send(200, _wf_body(4000))
                elif path == "/badhdr":
                    # nginx parses this name ('.' is outside its table) with
                    # invalid_header set; its proxy forwards the line.
                    self._send(200, _wf_body(4000),
                               extra=(("X-App.Version", "3"),))
                elif path in ("/chunked", "/eof"):
                    self.send_response(200)
                    self.end_headers()           # no Content-Length: close-delimited
                    body = _wf_body(9000)
                    for i in range(0, len(body), 1500):
                        self.wfile.write(body[i:i + 1500])
                        self.wfile.flush()
                elif path == "/max":
                    self.send_response(200)
                    self.send_header("Content-Length", str(_WF_CAP))
                    self.end_headers()
                    for _ in range(_WF_CAP // 65536):
                        self.wfile.write(b"m" * 65536)
                elif path == "/redir":
                    self._send(301, b"", extra=(("Location", "/target"),))
                elif path == "/target":
                    self._send(200, b"target")
                elif path == "/404":
                    self._send(404, b"nope")
                elif path == "/cl-over":
                    self.send_response(200)
                    self.send_header("Content-Length", str(_WF_CAP + 1))
                    self.end_headers()
                    self.wfile.flush()
                    owner.holds["cl-over"].wait(30)
                elif path == "/stream-over":
                    self.send_response(200)
                    self.end_headers()
                    for _ in range(_WF_CAP // 65536):
                        self.wfile.write(b"s" * 65536)
                    self.wfile.write(b"s" * 65536)
                elif path in ("/timeout", "/abort"):
                    owner.holds[path[1:]].wait(30)
                    self._send(200, b"late")
                else:
                    self._send(500, b"unrouted")

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 64

        self.server = Server(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def seen(self, path: str) -> list[dict]:
        with self.lock:
            return [h for p, h in self.records if p == path]

    def stop(self) -> None:
        for event in self.holds.values():
            event.set()
        self.server.shutdown()
        self.server.server_close()


def _wf_body(n: int) -> bytes:
    return bytes((i * 7 + 3) % 251 for i in range(n))


def _wf_server(names: str, node: int, origin: int, body: str,
               extra_listen: str = "", location: str = "") -> str:
    return (
        f"    server {{\n        listen 127.0.0.1:{node};{extra_listen}\n"
        f"        server_name {names};\n{body}\n"
        "        location / {\n"
        f"            proxy_pass http://127.0.0.1:{origin};\n"
        "            proxy_buffering off;\n"
        "            proxy_set_header Host $http_host;\n"
        "            proxy_set_header X-WF-Addr $server_addr:$server_port;\n"
        "            proxy_set_header X-WF-Conn $http_connection;\n"
        f"{location}        }}\n    }}\n")


def _wf_start(ng: Nginx, root: pathlib.Path, conf: str, probe_port: int):
    import subprocess

    (root / "logs").mkdir(exist_ok=True)
    cfg = root / "nginx.conf"
    cfg.write_text(conf)
    command = ng.runner + [str(ng.binary), "-p", str(root), "-c", str(cfg)]
    with (root / "stderr.log").open("w") as stderr:
        process = spawn_group(command, stdout=subprocess.DEVNULL, stderr=stderr)
    for _ in range(100):
        try:
            fetch(probe_port, "/probe")
            return process
        except OSError:
            time.sleep(0.05)
        if process.poll() is not None:
            break
    _stop_admin_server(process)
    raise AssertionError("warm fetch nginx did not start:\n"
                         + (root / "stderr.log").read_text())


def _wf_start_tls(ng: Nginx, root: pathlib.Path, conf: str, probe_port: int):
    """Like _wf_start, but the listener is ssl: ready = a TCP connect works."""
    import socket
    import subprocess

    (root / "logs").mkdir(exist_ok=True)
    cfg = root / "nginx.conf"
    cfg.write_text(conf)
    command = ng.runner + [str(ng.binary), "-p", str(root), "-c", str(cfg)]
    with (root / "stderr.log").open("w") as stderr:
        process = spawn_group(command, stdout=subprocess.DEVNULL, stderr=stderr)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", probe_port), 1).close()
            return process
        except OSError:
            time.sleep(0.05)
        if process.poll() is not None:
            break
    _stop_admin_server(process)
    raise AssertionError("warm fetch tls nginx did not start:\n"
                         + (root / "stderr.log").read_text())


def _wf_notices(root: pathlib.Path) -> dict:
    found = {}
    path = root / "error.log"
    if path.exists():
        for m in _WF_NOTICE.finditer(path.read_text(errors="replace")):
            found[m.group(1)] = m.groups()[1:]
    return found


def test_warm_fetch_loopback_outcomes(ng: Nginx) -> None:
    """WS-FETCH: the warm fetch client, driven by the TEST_FAULTS trigger
    cache_turbo_test_warm_fetch against a recording origin behind proxy_pass,
    reaches every documented outcome. One nginx, one server block per case:
    content-length and chunked and EOF-delimited bodies (crc32 matches), a
    body of exactly 10 MiB is ok, 10 MiB+1 (declared or streamed) is
    too_large, a response header line nginx calls invalid (X-App.Version) is
    skipped and the fetch is ok, a 301 is a status failure that never follows
    Location, a 404 logs [error] and skips the crawl, a held response times out at the
    configured timeout, an https URL on a plain-only block and an http URL
    on an ssl-only block are no_listener (the scheme decides the listener,
    WS-FETCH-TLS), a proxy_protocol-only listener is
    no_listener, every failure after the uri check names the uri while a
    uri that fails it logs as "" (WS-WARMFETCH-LOG-URI), a wildcard
    listener is reached on 127.0.0.1 at the URL's port, page mode
    succeeds, and a graceful SIGQUIT aborts a held fetch
    with exit 0 and no [alert]/[crit]/[emerg]."""
    import signal
    import tempfile
    import zlib

    load = f"load_module {ng.module};\n" if ng.module else ""
    node = ng.port + PORT_OFFSETS["warm_fetch_node"]
    wild = ng.port + PORT_OFFSETS["warm_fetch_wild"]
    tls = ng.port + PORT_OFFSETS["warm_fetch_tls"]
    pp = ng.port + PORT_OFFSETS["warm_fetch_pp"]
    org = ng.port + PORT_OFFSETS["warm_fetch_origin"]

    def sm(name: str, path: str, port: int = node, scheme: str = "http",
           timeout: str = "") -> str:
        return (f"        cache_turbo_warm_sitemap {scheme}://{name}:{port}{path};\n"
                f"        cache_turbo_test_warm_fetch sitemap{timeout};")

    with tempfile.TemporaryDirectory(prefix="wsf-loop-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        certs = gen_tls_certs(root / "certs")
        servers = [
            _wf_server("wf-ok.test", node, org, sm("wf-ok.test", "/ok")),
            _wf_server("wf-chunked.test", node, org,
                       sm("wf-chunked.test", "/chunked")),
            _wf_server("wf-eof.test", node, org, sm("wf-eof.test", "/eof"),
                       location="            chunked_transfer_encoding off;\n"),
            _wf_server("wf-max.test", node, org, sm("wf-max.test", "/max")),
            _wf_server("wf-redir.test", node, org,
                       sm("wf-redir.test", "/redir"),
                       location="            proxy_redirect off;\n"),
            _wf_server("wf-404.test", node, org, sm("wf-404.test", "/404")),
            _wf_server("wf-clover.test", node, org,
                       sm("wf-clover.test", "/cl-over")),
            _wf_server("wf-streamover.test", node, org,
                       sm("wf-streamover.test", "/stream-over")),
            _wf_server("wf-timeout.test", node, org,
                       sm("wf-timeout.test", "/timeout", timeout=" timeout=1000ms")),
            _wf_server("wf-abort.test", node, org,
                       sm("wf-abort.test", "/abort")),
            _wf_server("wf-https.test", node, org,
                       sm("wf-https.test", "/ok", scheme="https")),
            _wf_server("wf-page.test", node, org,
                       "        cache_turbo_test_warm_fetch page /page-ok;"),
            _wf_server("wf-nouri.test", node, org,
                       "        cache_turbo_test_warm_fetch page nouri;"),
            _wf_server("wf-badhdr.test", node, org,
                       sm("wf-badhdr.test", "/badhdr")),
            _wf_server("wf-wild.test", node, org,
                       sm("wf-wild.test", "/wild", port=wild),
                       extra_listen=f"\n        listen 0.0.0.0:{wild};"),
            f"    server {{\n        listen 127.0.0.1:{tls} ssl;\n"
            f"        ssl_certificate {certs['cert']};\n"
            f"        ssl_certificate_key {certs['key']};\n"
            "        server_name wf-tls.test;\n"
            + sm("wf-tls.test", "/ok", port=tls) + "\n"
            "        location / { return 204; }\n    }\n",
            f"    server {{\n        listen 127.0.0.1:{pp} proxy_protocol;\n"
            "        server_name wf-pp.test;\n"
            + sm("wf-pp.test", "/ok", port=pp) + "\n"
            "        location / { return 204; }\n    }\n",
        ]
        conf = (f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
                f"worker_processes 1;\nerror_log {root}/error.log notice;\n"
                "events {}\nhttp {\n    access_log off;\n"
                + "".join(servers) + "}\n")
        origin = _WfOrigin(org)
        process = None
        failed = True
        try:
            process = _wf_start(ng, root, conf, node)
            want = {s for s in (
                "wf-ok.test", "wf-chunked.test", "wf-eof.test", "wf-max.test",
                "wf-redir.test", "wf-404.test", "wf-clover.test",
                "wf-streamover.test", "wf-timeout.test", "wf-https.test",
                "wf-page.test", "wf-badhdr.test", "wf-wild.test",
                "wf-tls.test", "wf-pp.test", "wf-nouri.test")}
            deadline = time.time() + 30
            while time.time() < deadline and not want <= set(_wf_notices(root)):
                time.sleep(0.1)
            got = _wf_notices(root)
            assert want <= set(got), \
                f"missing warm fetch notices: {sorted(want - set(got))}"
            log = (root / "error.log").read_text(errors="replace")

            def case(name, mode, outcome, status=None, crawl=None):
                g = got[name]
                assert g[0] == mode and g[1] == outcome, \
                    f"case {name}: want {mode}/{outcome}, got {g}"
                if status is not None:
                    assert int(g[2]) == status, f"case {name}: status {g[2]}"
                if crawl is not None:
                    assert g[5] == crawl, f"case {name}: crawl {g[5]}"
                return g

            g = case("wf-ok.test", "sitemap", "ok", 200, "ok")
            assert int(g[3]) == 4000 and g[4] == "%08x" % zlib.crc32(_wf_body(4000)), \
                f"case ok CL: bytes/crc32 mismatch {g}"
            for name, size in (("wf-chunked.test", 9000), ("wf-eof.test", 9000)):
                g = case(name, "sitemap", "ok", 200, "ok")
                assert int(g[3]) == size and g[4] == "%08x" % zlib.crc32(_wf_body(size)), \
                    f"case {name}: bytes/crc32 mismatch {g}"
            g = case("wf-max.test", "sitemap", "ok", 200, "ok")
            assert int(g[3]) == _WF_CAP, f"case exactly 10 MiB: bytes {g[3]}"
            # PR750-CR10: a header line nginx parsed with invalid_header (name
            # holds '.') is skipped, not a malformed response.
            g = case("wf-badhdr.test", "sitemap", "ok", 200, "ok")
            assert int(g[3]) == 4000 and g[4] == "%08x" % zlib.crc32(_wf_body(4000)), \
                f"case invalid header name: bytes/crc32 mismatch {g}"
            assert "invalid header line" not in log, \
                "case invalid header name: reported a malformed header line"
            case("wf-redir.test", "sitemap", "status", 301, "skipped")
            assert not origin.seen("/target"), \
                "case 301: the client followed Location to /target"
            case("wf-404.test", "sitemap", "status", 404, "skipped")
            assert re.search(r"\[error\].*warm fetch of \"/404\" for server "
                             r"\"wf-404.test\".*failed: status", log), \
                "case 404: no [error] failure line"
            case("wf-clover.test", "sitemap", "too_large", None, "skipped")
            case("wf-streamover.test", "sitemap", "too_large", None, "skipped")
            case("wf-timeout.test", "sitemap", "timeout", None, "skipped")
            case("wf-https.test", "sitemap", "no_listener", None, "skipped")
            assert re.search(r"\[error\].*warm fetch of \"/ok\" for server "
                             r"\"wf-https.test\".*failed: no_listener", log), \
                "case https-on-plain: no [error] no_listener line"
            case("wf-tls.test", "sitemap", "no_listener", None, "skipped")
            assert re.search(r"\[error\].*warm fetch of \"/ok\" for server "
                             r"\"wf-tls.test\".*failed: no_listener", log), \
                "case ssl-only listener: no [error] no_listener line"
            case("wf-pp.test", "sitemap", "no_listener", None, "skipped")
            assert re.search(r"\[error\].*warm fetch of \"/ok\" for server "
                             r"\"wf-pp.test\".*failed: no_listener", log), \
                "case proxy_protocol-only: no [error] no_listener line"
            # WS-WARMFETCH-LOG-URI: a uri that fails uri_ok is never named.
            case("wf-nouri.test", "page", "invalid", None, "-")
            assert re.search(r"\[warn\].*warm fetch of \"\" for server "
                             r"\"wf-nouri.test\".*failed: invalid \(the uri does "
                             r"not start", log), \
                "case invalid uri: no [warn] invalid line with an empty uri"
            g = case("wf-page.test", "page", "ok", 200, "-")
            assert origin.seen("/page-ok"), "case page mode: origin saw no request"
            wild_seen = origin.seen("/wild")
            case("wf-wild.test", "sitemap", "ok", 200, "ok")
            assert wild_seen and wild_seen[0]["x-wf-addr"] == f"127.0.0.1:{wild}", \
                f"case wildcard: arrived at {wild_seen[:1]}"
            assert wild_seen[0]["host"] == f"wf-wild.test:{wild}", \
                f"case wildcard: Host {wild_seen[0]['host']!r}"
            ok_seen = origin.seen("/ok")
            assert ok_seen and ok_seen[0]["user-agent"] == _WF_UA \
                and ok_seen[0]["x-wf-conn"] == "close", \
                f"case ok CL: request headers {ok_seen[:1]}"

            # Graceful quit: the held fetch is aborted. Every other hold is
            # released first; the abort hold only after the notice, since
            # nginx waits for the proxied in-flight request.
            for name, event in origin.holds.items():
                if name != "abort":
                    event.set()
            assert "wf-abort.test" not in got, "abort case finished before SIGQUIT"
            deadline = time.time() + 10
            while time.time() < deadline and not origin.seen("/abort"):
                time.sleep(0.05)
            assert origin.seen("/abort"), "case abort: fetch never reached origin"
            process.send_signal(signal.SIGQUIT)
            deadline = time.time() + 10
            while time.time() < deadline and "wf-abort.test" not in _wf_notices(root):
                time.sleep(0.05)
            aborted = _wf_notices(root).get("wf-abort.test")
            origin.holds["abort"].set()
            assert aborted and aborted[1] == "aborted", \
                f"case SIGQUIT abort: got {aborted}"
            returncode = process.wait(timeout=15)
            assert returncode == 0, f"case SIGQUIT abort: exit {returncode}"
            log = (root / "error.log").read_text(errors="replace")
            for level in ("[alert]", "[crit]", "[emerg]"):
                assert level not in log, f"{level} in error.log:\n{log[-2000:]}"
            failed = False
        finally:
            origin.stop()
            if process is not None:
                _stop_admin_server(process)
            if failed:
                log = root / "error.log"
                print("warm fetch error.log tail:\n"
                      + (log.read_text(errors="replace")[-3000:]
                         if log.exists() else "<none>"))


def _wft_server(names: str, port: int, origin: int, certs: dict, body: str,
                extra: str = "") -> str:
    """WS-FETCH-TLS: one ssl server block proxying to the recording origin,
    reporting the SNI name and TLS version it saw as X-WF-* headers (an
    empty value is not sent, so a missing SNI shows as no header)."""
    return (
        f"    server {{\n        listen 127.0.0.1:{port} ssl;\n"
        f"        ssl_certificate {certs['cert']};\n"
        f"        ssl_certificate_key {certs['key']};\n"
        f"        server_name {names};\n{extra}{body}\n"
        "        location / {\n"
        f"            proxy_pass http://127.0.0.1:{origin};\n"
        "            proxy_buffering off;\n"
        "            proxy_set_header Host $http_host;\n"
        "            proxy_set_header X-WF-Conn $http_connection;\n"
        "            proxy_set_header X-WF-SNI $ssl_server_name;\n"
        "            proxy_set_header X-WF-Proto $ssl_protocol;\n"
        "        }\n    }\n")


# nginx 1.22.1 core logs the client-side unrecognized-name alert (112) of an
# ssl_reject_handshake server at [crit]; 1.31.10 logs it at [error]. This one
# exact line is the only tolerated [crit] and only in test_warm_fetch_tls.
_WFT_REJECT_CRIT = "SSL_do_handshake() failed (SSL: error:0A000458:SSL routines"


def test_warm_fetch_tls(ng: Nginx) -> None:
    """WS-FETCH-TLS: the warm fetch client speaks TLS to the block's own ssl
    listener over loopback. One nginx, one ssl server block per case: a
    sitemap https URL is ok (crc32 matches) and the origin sees exactly two
    anonymous GETs (the test fetch and the block's own crawl, whose end line
    the test awaits), each with Host name:port, SNI = the configured host,
    TLS 1.2 or 1.3, the fixed User-Agent and Connection close; page mode over https is
    ok with SNI = the server_name; an IP-literal server_name sends no SNI;
    a page host= that is not a literal server_name is invalid, names its
    uri in the failure line and never
    reaches the origin; a server that rejects the handshake (unrecognized
    name) is a handshake failure that never reaches the origin; and a
    graceful SIGQUIT aborts a held TLS fetch with exit 0, no open socket
    left and no [alert]/[emerg] (and no [crit] but the one core
    ssl_reject_handshake line on nginx < 1.31)."""
    import signal
    import tempfile
    import zlib

    load = f"load_module {ng.module};\n" if ng.module else ""
    node = ng.port + PORT_OFFSETS["warm_fetch_tls_node"]
    org = ng.port + PORT_OFFSETS["warm_fetch_tls_origin"]

    def sm(name: str, path: str) -> str:
        return (f"        cache_turbo_warm_sitemap https://{name}:{node}{path};\n"
                "        cache_turbo_test_warm_fetch sitemap;")

    with tempfile.TemporaryDirectory(prefix="wsf-tls-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        certs = gen_tls_certs(root / "certs")
        servers = [
            # First block = default server for the SNI-less (IP) fetch.
            _wft_server("wft-default.test", node, org, certs, ""),
            _wft_server("wft-ok.test", node, org, certs, sm("wft-ok.test", "/ok")),
            _wft_server("wft-page.test", node, org, certs,
                        "        cache_turbo_test_warm_fetch page /page-tls https;"),
            _wft_server("127.0.0.1", node, org, certs,
                        "        cache_turbo_test_warm_fetch page /ip https;"),
            _wft_server("wft-gate.test", node, org, certs,
                        "        cache_turbo_test_warm_fetch page /gate https "
                        "host=evil.example;"),
            _wft_server("wft-rej.test", node, org, certs,
                        "        cache_turbo_test_warm_fetch page /rej https;",
                        extra="        ssl_reject_handshake on;\n"),
            _wft_server("wft-abort.test", node, org, certs,
                        sm("wft-abort.test", "/abort")),
        ]
        conf = (f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
                f"worker_processes 1;\nerror_log {root}/error.log notice;\n"
                "events {}\nhttp {\n    access_log off;\n"
                + "".join(servers) + "}\n")
        origin = _WfOrigin(org)
        process = None
        failed = True
        try:
            process = _wf_start_tls(ng, root, conf, node)
            want = {"wft-ok.test", "wft-page.test", "127.0.0.1",
                    "wft-gate.test", "wft-rej.test"}
            deadline = time.time() + 30
            while time.time() < deadline and not want <= set(_wf_notices(root)):
                time.sleep(0.1)
            got = _wf_notices(root)
            assert want <= set(got), \
                f"missing warm fetch notices: {sorted(want - set(got))}"
            log = (root / "error.log").read_text(errors="replace")

            def case(name, mode, outcome, status=None, crawl=None):
                g = got[name]
                assert g[0] == mode and g[1] == outcome, \
                    f"case {name}: want {mode}/{outcome}, got {g}"
                if status is not None:
                    assert int(g[2]) == status, f"case {name}: status {g[2]}"
                if crawl is not None:
                    assert g[5] == crawl, f"case {name}: crawl {g[5]}"
                return g

            # T1: sitemap over https.
            g = case("wft-ok.test", "sitemap", "ok", 200, "ok")
            assert int(g[3]) == 4000 and g[4] == "%08x" % zlib.crc32(_wf_body(4000)), \
                f"T1: bytes/crc32 mismatch {g}"
            # The wft-ok.test block also registers a crawl unit (the crawler
            # is live for every block that sets warm_sitemap), which GETs the
            # same /ok about a second after start; /ok is not XML, so that
            # crawl ends sitemap_failed. Wait for its end line, then the count
            # is exact: the test fetch plus the crawl, never a duplicate send.
            end = re.compile(r"warm crawl of \"https://wft-ok\.test:\d+/ok\" "
                             r"for server \"wft-ok\.test\" ended: "
                             r"result=sitemap_failed")
            deadline = time.time() + 30
            while time.time() < deadline and not end.search(
                    (root / "error.log").read_text(errors="replace")):
                time.sleep(0.1)
            assert end.search((root / "error.log").read_text(errors="replace")), \
                "T1: the wft-ok.test crawl never ended"
            seen = origin.seen("/ok")
            assert len(seen) == 2, f"T1: origin saw {len(seen)} GET /ok, want 2"
            for h in seen:
                assert h.get("host") == f"wft-ok.test:{node}", \
                    f"T1: Host {h.get('host')!r}"
                assert h.get("x-wf-sni") == "wft-ok.test", \
                    f"T1: SNI {h.get('x-wf-sni')!r}"
                assert h.get("x-wf-proto") in ("TLSv1.2", "TLSv1.3"), \
                    f"T1: protocol {h.get('x-wf-proto')!r}"
                assert "cookie" not in h and "authorization" not in h, \
                    f"T1: credentials {h}"
                assert h.get("user-agent") == _WF_UA, \
                    f"T1: UA {h.get('user-agent')!r}"
                assert h.get("x-wf-conn") == "close", \
                    f"T1: Connection {h.get('x-wf-conn')!r}"

            # T2: page mode over https.
            case("wft-page.test", "page", "ok", 200, "-")
            seen = origin.seen("/page-tls")
            assert seen, "T2: origin saw no /page-tls"
            assert seen[0].get("x-wf-sni") == "wft-page.test", \
                f"T2: SNI {seen[0].get('x-wf-sni')!r}"
            assert seen[0].get("host") == "wft-page.test", f"T2: Host {seen[0].get('host')!r}"

            # T3: IP-literal server_name sends no SNI.
            case("127.0.0.1", "page", "ok", 200, "-")
            seen = origin.seen("/ip")
            assert seen, "T3: origin saw no /ip"
            assert not seen[0].get("x-wf-sni"), f"T3: SNI {seen[0].get('x-wf-sni')!r}"

            # T4: a host that is not a literal server_name is refused.
            case("wft-gate.test", "page", "invalid", None, "-")
            assert re.search(r"\[warn\].*warm fetch of \"/gate\" for server "
                             r"\"wft-gate.test\".*failed: invalid", log), \
                "T4: no [warn] invalid line naming /gate"
            assert not origin.seen("/gate"), "T4: /gate reached the origin"

            # T5: handshake rejected by the server.
            case("wft-rej.test", "page", "handshake", None, "-")
            assert re.search(r"\[warn\].*for server \"wft-rej.test\".*failed: handshake",
                             log), "T5: no [warn] handshake line"
            assert not origin.seen("/rej"), "T5: /rej reached the origin"

            # T6: SIGQUIT aborts a held TLS fetch.
            for name, event in origin.holds.items():
                if name != "abort":
                    event.set()
            assert "wft-abort.test" not in got, "T6: abort case finished before SIGQUIT"
            deadline = time.time() + 10
            while time.time() < deadline and not origin.seen("/abort"):
                time.sleep(0.05)
            assert origin.seen("/abort"), "T6: fetch never reached origin"
            process.send_signal(signal.SIGQUIT)
            deadline = time.time() + 10
            while time.time() < deadline and "wft-abort.test" not in _wf_notices(root):
                time.sleep(0.05)
            aborted = _wf_notices(root).get("wft-abort.test")
            origin.holds["abort"].set()
            assert aborted and aborted[1] == "aborted", f"T6: got {aborted}"
            returncode = process.wait(timeout=15)
            assert returncode == 0, f"T6: exit {returncode}"

            log = (root / "error.log").read_text(errors="replace")
            for line in log.splitlines():
                for level in ("[alert]", "[emerg]"):
                    assert level not in line, f"{level} in error.log:\n{line}"
                if "[crit]" in line:
                    assert _WFT_REJECT_CRIT in line and "alert number 112" in line, \
                        f"unexpected [crit] in error.log:\n{line}"
            assert "open socket" not in log, f"open socket left:\n{log[-2000:]}"
            failed = False
        finally:
            origin.stop()
            if process is not None:
                _stop_admin_server(process)
            if failed:
                log = root / "error.log"
                print("warm fetch tls error.log tail:\n"
                      + (log.read_text(errors="replace")[-3000:]
                         if log.exists() else "<none>"))


class _WcNode:
    """WS-SCHEDULER: one private nginx (four workers unless `workers`) for a
    crawl scenario; `main_extra` is main-context text (a thread_pool). The
    "warm.test" server carries the unit; a second server in the same nginx is
    the origin and logs "$msec $request_uri" per request, so a test can count
    page hits and read their spacing."""

    def __init__(self, ng: Nginx, root: pathlib.Path, unit: str, *,
                 http_extra: str = "", front_extra: str = "",
                 origin_extra: str = "", worker_connections: int = 256,
                 server_name: str = "warm.test", workers: int = 4,
                 main_extra: str = "") -> None:
        self.ng = ng
        self.root = root
        self.front = ng.port + PORT_OFFSETS["warm_crawl_front"]
        self.origin = ng.port + PORT_OFFSETS["warm_crawl_origin"]
        self.hold = ng.port + PORT_OFFSETS["warm_crawl_hold"]
        self.host = f"http://warm.test:{self.front}"
        self.process = None
        self.master = 0
        load = f"load_module {ng.module};\n" if ng.module else ""
        (root / "www").mkdir()
        (root / "warm").mkdir()
        self.conf_text = (
            f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
            f"worker_processes {workers};\n{main_extra}"
            f"error_log {root}/error.log notice;\n"
            f"events {{ worker_connections {worker_connections}; }}\nhttp {{\n"
            "    access_log off;\n    log_format o '$msec $request_uri';\n"
            f"{http_extra}\n"
            f"    server {{\n        listen 127.0.0.1:{self.origin};\n"
            "        server_name origin.test;\n"
            f"        access_log {root}/origin.log o;\n"
            f"        location ~ \\.xml$ {{ root {root}/www; "
            "default_type application/xml; }\n"
            "        location / { return 200 \"page $uri\\n\"; }\n"
            f"{origin_extra}    }}\n"
            f"    server {{\n        listen 127.0.0.1:{self.front};\n"
            f"        server_name {server_name};\n        {unit}\n"
            f"        location / {{ proxy_pass http://127.0.0.1:{self.origin}; }}\n"
            f"{front_extra}    }}\n}}\n")

    def urlset(self, paths) -> str:
        return ('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns='
                '"http://www.sitemaps.org/schemas/sitemap/0.9">'
                + "".join(f"<url><loc>{self.host}{p}</loc></url>" for p in paths)
                + "</urlset>")

    def index(self, paths) -> str:
        return ('<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns='
                '"http://www.sitemaps.org/schemas/sitemap/0.9">'
                + "".join(f"<sitemap><loc>{self.host}{p}</loc></sitemap>"
                          for p in paths) + "</sitemapindex>")

    def start(self) -> None:
        import subprocess

        (self.root / "logs").mkdir(exist_ok=True)
        cfg = self.root / "nginx.conf"
        cfg.write_text(self.conf_text)
        command = self.ng.runner + [str(self.ng.binary), "-p", str(self.root),
                                    "-c", str(cfg)]
        with (self.root / "stderr.log").open("w") as stderr:
            self.process = spawn_group(command, stdout=subprocess.DEVNULL,
                                       stderr=stderr)
        for _ in range(100):
            try:
                fetch(self.origin, "/probe")
                break
            except OSError:
                time.sleep(0.05)
            if self.process.poll() is not None:
                break
        else:
            raise AssertionError("warm crawl nginx did not start")
        if self.process.poll() is not None:
            raise AssertionError("warm crawl nginx did not start:\n"
                                 + (self.root / "stderr.log").read_text())
        self.master = int((self.root / "nginx.pid").read_text())

    def log(self) -> str:
        path = self.root / "error.log"
        return path.read_text(errors="replace") if path.exists() else ""

    def ends(self) -> list[str]:
        return re.findall(r"warm crawl of .* ended: (.*)", self.log())

    def starts(self) -> list[tuple[str, str]]:
        """(pid, "reason=... gen=N") of every "started" notice."""
        return re.findall(
            r"\[notice\] (\d+)#\d+: cache_turbo: warm crawl of .* started "
            r"\((reason=\S+ gen=\d+)\)", self.log())

    def elected(self) -> list[tuple[str, str]]:
        return re.findall(
            r"\[notice\] (\d+)#\d+: cache_turbo: warm crawler elected "
            r"\(gen=(\d+)\)", self.log())

    def hits(self) -> list[tuple[float, str]]:
        path = self.root / "origin.log"
        if not path.exists():
            return []
        return [(float(line.split()[0]), line.split()[1])
                for line in path.read_text().splitlines()
                if line.strip() and line.split()[1] != "/probe"]

    def pages(self) -> list[str]:
        return [uri for _, uri in self.hits() if uri.startswith("/p/")]

    def wait(self, pred, limit: float) -> bool:
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.1)
        return bool(pred())

    def gone(self, pid: int) -> bool:
        try:
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        except OSError:
            return True
        return stat.rsplit(") ", 1)[1].split()[0] == "Z"

    def quit(self) -> float:
        """SIGQUIT the master (pid file + /proc, never pgrep); seconds to gone."""
        began = time.monotonic()
        os.kill(self.master, signal.SIGQUIT)
        while not self.gone(self.master) and time.monotonic() - began < 15:
            time.sleep(0.05)
        elapsed = time.monotonic() - began
        assert self.gone(self.master), "master survived SIGQUIT for 15 s"
        return elapsed

    def no_alert(self) -> None:
        bad = [line for line in self.log().splitlines()
               if re.search(r"\[(alert|crit)\]", line)]
        assert not bad, "alert/crit in error.log:\n" + "\n".join(bad[:5])

    def close(self, failed: bool) -> None:
        if self.process is not None:
            if self.process.poll() is None:
                kill_group(self.process)
            self.process.wait()
        if failed:
            print("warm crawl error.log tail:\n" + self.log()[-3000:])


def _wc_run(ng: Nginx, unit: str, files: dict, body, **kwargs) -> None:
    """Run body(node) against a started _WcNode; files are written to its www
    directory first (a callable value gets the node and returns the text)."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        node = _WcNode(ng, root, unit, **kwargs)
        for name, text in files.items():
            content = text(node) if callable(text) else text
            if isinstance(content, bytes):
                (root / "www" / name).write_bytes(content)
            else:
                (root / "www" / name).write_text(content)
        failed = True
        try:
            node.start()
            body(node)
            failed = False
        finally:
            node.close(failed)


def _wc_sibling(ng: Nginx, names: str) -> str:
    """WS-DUP-SERVERNAME: http_extra text defining log format h and a server
    block listed BEFORE the warm.test block on the same front listener, so
    nginx routes `names` to it. It answers itself and logs
    "$http_host $request_uri" to <prefix>/sibling.log."""
    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    return ("    log_format h '$http_host $request_uri';\n"
            f"    server {{\n        listen 127.0.0.1:{front};\n"
            f"        server_name {names};\n"
            "        access_log sibling.log h;\n"
            "        location / { return 200 \"sibling\\n\"; }\n    }\n")


def _wc_sibling_seen(node) -> list[str]:
    path = node.root / "sibling.log"
    return path.read_text().splitlines() if path.exists() else []


def _wc_start_log(node) -> str:
    """Configuration-time lines land on stderr and the startup log file."""
    return "".join(path.read_text(errors="replace")
                   for path in (node.root / "stderr.log",
                                node.root / "logs" / "error.log",
                                node.root / "error.log") if path.exists())


def _wc_path_hosts(ng: Nginx, label: str, server_name: str,
                   locs: list[tuple[str, str]],
                   want: list[tuple[str, str]], dropped: int,
                   sibling: str = "", shadowed: tuple = ()) -> None:
    """WS-PATH-HOST-LITERAL: a path-form sitemap in a block whose
    server_name list is `server_name`. Every <loc> on any LITERAL name of
    the block is crawled, exact and ASCII case-insensitive, with that
    configured name (never the document's spelling) plus the <loc>'s port
    as Host; a <loc> on a foreign host, a prefix or extension of a literal
    name, or a host only a regex, wildcard or leading-dot name would match
    is dropped and counted. `locs` are (host, path) pairs, `want` the
    (Host header, path) pairs the front listener must see, `dropped` the
    end line's dropped_doc. `sibling` (WS-DUP-SERVERNAME) is the
    server_name list of an earlier block on the front listener: it must
    see no request, and each name in `shadowed` gets its start [warn]."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        node = _WcNode(ng, root,
                       "cache_turbo_warm_sitemap sitemap.xml; "
                       f"cache_turbo_warm_dir {root}/warm; "
                       "cache_turbo_warm_rate 50;",
                       server_name=server_name,
                       http_extra=(_wc_sibling(ng, sibling) if sibling else
                                   "    log_format h '$http_host $request_uri';"),
                       front_extra=f"        access_log {root}/front.log h;\n")
        (root / "warm" / "sitemap.xml").write_text(
            '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns='
            '"http://www.sitemaps.org/schemas/sitemap/0.9">'
            + "".join(f"<url><loc>http://{host}:{node.front}{path}</loc></url>"
                      for host, path in locs) + "</urlset>")
        failed = True
        try:
            node.start()
            assert node.wait(lambda: len(node.ends()) >= 1, 15), \
                f"{label}: no end line"
            time.sleep(0.5)
            end = node.ends()
            assert len(end) == 1 and "result=done" in end[0] \
                and f"fetched={len(want)} " in end[0] \
                and f"dropped_doc={dropped} " in end[0], f"{label}: end {end}"
            front = root / "front.log"
            seen = sorted(tuple(line.split()) for line in
                          (front.read_text().splitlines()
                           if front.exists() else []))
            assert seen == sorted((f"{h}:{node.front}", p) for h, p in want), \
                f"{label}: front saw {seen}"
            assert sorted(node.pages()) == sorted(p for _, p in want), \
                f"{label}: origin pages {node.pages()}"
            assert not _wc_sibling_seen(node), \
                f"{label}: the sibling block saw {_wc_sibling_seen(node)}"
            for name in shadowed:
                warn = (f'server_name "{name}" of server "warm.test" is not '
                        "warmed: an earlier server on")
                assert warn in _wc_start_log(node), \
                    f"{label}: no start [warn] for {name}"
            node.no_alert()
            failed = False
        finally:
            node.close(failed)


def test_warm_crawl_pipeline(ng: Nginx) -> None:
    """WS-SCHEDULER: the real warm_sitemap crawl (no fault gate) against a
    recording origin in the same four-worker nginx. T1 once: each of 5 URLs is
    fetched once, one elected line and one started line from one pid. T2 rate:
    warm_rate 2 spaces every origin request, sitemap included, >= 0.45 s apart.
    T3 max: warm_max 3 of 10 URLs fetches 3 pages and ends result=cap
    dropped_cap=7. T4 index: only the urlset children's pages are fetched, a
    nested index is an [error] and never followed. T9 path form: a sitemap
    under warm_dir is read from disk and its pages crawled; a final-component
    symlink is refused with its [error] and no page is fetched. WS-GZIP T10-T14
    gzip sitemaps: T10 URL form .xml.gz, T11 path form, T12 bomb (one
    GZIP_TOO_LARGE, never the plain TOO_LARGE), T13 index with one corrupt
    gzip child (GZIP_CORRUPT, failed=1), T14 name/body mismatch both ways.
    WS-PATH-HOST-LITERAL T18-T19: a path-form <loc> host is any literal
    server_name of the block (_wc_path_hosts)."""
    import gzip
    import tempfile

    front = ng.port + PORT_OFFSETS["warm_crawl_front"]

    def unit(rest: str) -> str:
        return (f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
                + rest)

    def t1(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 12), "T1: no end line"
        time.sleep(0.5)
        assert sorted(node.pages()) == [f"/p/{i}" for i in range(1, 6)], \
            f"T1: origin pages {node.pages()}"
        starts = node.starts()
        assert len(starts) == 1, f"T1: start lines {starts}"
        assert len(node.elected()) == 1, f"T1: elected {node.elected()}"
        assert len(node.ends()) == 1, f"T1: ends {node.ends()}"
        assert "result=done" in node.ends()[0] and "fetched=5 " in node.ends()[0], \
            f"T1: end {node.ends()}"
        assert "sitemaps=1 " in node.ends()[0], f"T1: end {node.ends()}"

    _wc_run(ng, unit("cache_turbo_warm_rate 50;"),
            {"sitemap.xml": lambda n: n.urlset([f"/p/{i}" for i in range(1, 6)])}, t1)

    def t2(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 15), "T2: no end line"
        times = [t for t, _ in node.hits()]
        assert len(node.pages()) == 6, f"T2: pages {node.pages()}"
        gaps = [round(times[i + 1] - times[i], 3)
                for i in range(len(times) - 1)]
        assert len(gaps) == 6 and min(gaps) >= 0.45, f"T2: gaps {gaps}"

    _wc_run(ng, unit("cache_turbo_warm_rate 2;"),
            {"sitemap.xml": lambda n: n.urlset([f"/p/{i}" for i in range(1, 7)])}, t2)

    def t3(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 12), "T3: no end line"
        time.sleep(0.5)
        assert len(node.pages()) == 3, f"T3: pages {node.pages()}"
        end = node.ends()
        assert len(end) == 1 and "result=cap" in end[0] \
            and "dropped_cap=7 " in end[0], f"T3: end {end}"

    _wc_run(ng, unit("cache_turbo_warm_rate 50; cache_turbo_warm_max 3;"),
            {"sitemap.xml": lambda n: n.urlset([f"/p/{i}" for i in range(1, 11)])}, t3)

    def t4(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 12), "T4: no end line"
        time.sleep(0.5)
        xml = [uri for _, uri in node.hits() if uri.endswith(".xml")]
        assert sorted(node.pages()) == ["/p/c1a", "/p/c1b", "/p/c2a"], \
            f"T4: pages {node.pages()}"
        assert "/c3.xml" not in xml, f"T4: nested child fetched {xml}"
        assert "nested sitemap index not followed" in node.log(), "T4: no [error]"
        end = node.ends()
        assert len(end) == 1 and "result=done" in end[0] \
            and "sitemaps=4 " in end[0], f"T4: end {end}"

    _wc_run(ng, unit("cache_turbo_warm_rate 50;"),
            {"sitemap.xml": lambda n: n.index(["/c1.xml", "/nested.xml", "/c2.xml"]),
             "c1.xml": lambda n: n.urlset(["/p/c1a", "/p/c1b"]),
             "c2.xml": lambda n: n.urlset(["/p/c2a"]),
             "nested.xml": lambda n: n.index(["/c3.xml"]),
             "c3.xml": lambda n: n.urlset(["/p/c3a"])}, t4)

    # WS-GZIP. The origin serves www/*.gz as stored bytes (no gzip filter).
    gz_origin = "        location ~ \\.gz$ { root www; default_type application/gzip; }\n"

    def gz_end(node, label: str, result: str) -> str:
        assert node.wait(lambda: len(node.ends()) >= 1, 15), f"{label}: no end line"
        time.sleep(0.5)
        end = node.ends()
        assert len(end) == 1 and f"result={result}" in end[0], f"{label}: end {end}"
        return end[0]

    def gz_errors(node, text: str) -> list[str]:
        return [line for line in node.log().splitlines()
                if "[error]" in line and text in line]

    pages3 = [f"/p/{i}" for i in range(1, 4)]

    def t10(node):
        end = gz_end(node, "T10", "done")
        assert sorted(node.pages()) == pages3, f"T10: pages {node.pages()}"
        assert "sitemaps=1 " in end and "fetched=3 " in end, f"T10: end {end}"
        assert not gz_errors(node, "refused"), "T10: a refusal was logged"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml.gz; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml.gz":
                lambda n: gzip.compress(n.urlset(pages3).encode(), mtime=0)},
            t10, origin_extra=gz_origin)

    # T11 path form: read from warm_dir, inflated, crawled; never fetched.
    with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        node = _WcNode(ng, root,
                       "cache_turbo_warm_sitemap sitemap.xml.gz; "
                       f"cache_turbo_warm_dir {root}/warm; "
                       "cache_turbo_warm_rate 50;")
        (root / "warm" / "sitemap.xml.gz").write_bytes(
            gzip.compress(node.urlset(pages3).encode(), mtime=0))
        failed = True
        try:
            node.start()
            end = gz_end(node, "T11", "done")
            assert sorted(node.pages()) == pages3, f"T11: pages {node.pages()}"
            assert "sitemaps=1 " in end, f"T11: end {end}"
            assert not [u for _, u in node.hits()
                        if u.endswith((".xml", ".gz"))], \
                "T11: the origin was asked for the sitemap"
            node.no_alert()
            failed = False
        finally:
            node.close(failed)

    # WS-PATH-HOST-LITERAL T18: any literal server_name of the block is a
    # path-form <loc> host, the second one included; foreign, prefix and
    # extension hosts stay dropped.
    _wc_path_hosts(
        ng, "T18", "warm.test alias.test",
        [("warm.test", "/p/w1"), ("alias.test", "/p/a1"),
         ("ALIAS.Test", "/p/a2"), ("foreign.test", "/p/f1"),
         ("alias.test.evil", "/p/f2"), ("alias.tes", "/p/f3")],
        [("warm.test", "/p/w1"), ("alias.test", "/p/a1"),
         ("alias.test", "/p/a2")], 3)
    # T19: regex, wildcard and leading-dot names (one first in the list) are
    # never a crawl host; the literal names still are.
    _wc_path_hosts(
        ng, "T19", "~^re[0-9]+\\.test$ *.wild.test warm.test .dot.test "
        "alias.test",
        [("re1.test", "/p/r1"), ("x.wild.test", "/p/x1"),
         ("y.dot.test", "/p/d1"), ("dot.test", "/p/d2"),
         ("warm.test", "/p/w1"), ("alias.test", "/p/a1")],
        [("warm.test", "/p/w1"), ("alias.test", "/p/a1")], 4)
    # WS-DUP-SERVERNAME T20: an earlier block on the same listener owns
    # shadow.test (exact) and dotshadow.test (via .dotshadow.test); nginx
    # routes those Hosts to it, so the crawl drops their <loc>s and never
    # requests them, while the unshared alias.test is still crawled.
    _wc_path_hosts(
        ng, "T20", "warm.test shadow.test alias.test dotshadow.test",
        [("warm.test", "/p/w1"), ("shadow.test", "/p/s1"),
         ("alias.test", "/p/a1"), ("DOTSHADOW.test", "/p/d1")],
        [("warm.test", "/p/w1"), ("alias.test", "/p/a1")], 2,
        sibling="shadow.test .dotshadow.test",
        shadowed=("shadow.test", "dotshadow.test"))

    # T21: a URL-form sitemap on a name the earlier block owns is refused by
    # the host gate before any request: no sitemap or page reaches either
    # block or the origin, one [error] names the reason.
    def t21(node):
        gz_end(node, "T21", "sitemap_failed")
        assert not node.hits(), f"T21: origin saw {node.hits()}"
        assert not _wc_sibling_seen(node), \
            f"T21: the sibling block saw {_wc_sibling_seen(node)}"
        refused = gz_errors(node, "a server_name an earlier server on this "
                                  "server's listener owns")
        assert len(refused) == 1, f"T21: refusal lines {refused}"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://shadow.test:{front}"
            "/sitemap.xml; cache_turbo_warm_rate 50;",
            {"sitemap.xml": lambda n: n.urlset(pages3)}, t21,
            server_name="warm.test shadow.test",
            http_extra=_wc_sibling(ng, "shadow.test"))

    def t12(node):
        gz_end(node, "T12", "sitemap_failed")
        assert not node.pages(), f"T12: pages {node.pages()}"
        assert len(gz_errors(node, "refused: GZIP_TOO_LARGE")) == 1, \
            f"T12: GZIP_TOO_LARGE lines {gz_errors(node, 'refused')}"
        assert "refused: TOO_LARGE" not in node.log(), "T12: plain TOO_LARGE"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml.gz; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml.gz": lambda n: gzip.compress(
                n.urlset(["/p/1"]).replace(
                    "</urlset>", " " * (12 * 1024 * 1024) + "</urlset>").encode(),
                mtime=0)},
            t12, origin_extra=gz_origin)

    def bad_crc(n) -> bytes:
        blob = bytearray(gzip.compress(n.urlset(["/p/c2a"]).encode(), mtime=0))
        blob[-8] ^= 0xFF
        return bytes(blob)

    def t13(node):
        end = gz_end(node, "T13", "done")
        assert sorted(node.pages()) == ["/p/c1a", "/p/c3a"], \
            f"T13: pages {node.pages()}"
        assert "failed=1 " in end and "sitemaps=4 " in end, f"T13: end {end}"
        bad = gz_errors(node, "refused: GZIP_CORRUPT (incorrect data check)")
        assert len(bad) == 1 and len(gz_errors(node, "refused")) == 1, \
            f"T13: refusals {gz_errors(node, 'refused')}"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml": lambda n: n.index(
                ["/c1.xml.gz", "/c2.xml.gz", "/c3.xml"]),
             "c1.xml.gz": lambda n: gzip.compress(
                 n.urlset(["/p/c1a"]).encode(), mtime=0),
             "c2.xml.gz": bad_crc,
             "c3.xml": lambda n: n.urlset(["/p/c3a"])},
            t13, origin_extra=gz_origin)

    # T14: the body decides, not the name.
    def t14(node):
        end = gz_end(node, "T14", "done")
        assert sorted(node.pages()) == pages3, f"T14: pages {node.pages()}"
        assert "fetched=3 " in end, f"T14: end {end}"
        assert not gz_errors(node, "refused"), "T14: a refusal was logged"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml":
                lambda n: gzip.compress(n.urlset(pages3).encode(), mtime=0)}, t14)
    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml.gz; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml.gz": lambda n: n.urlset(pages3)}, t14,
            origin_extra=gz_origin)

    # T15: the runtime SSRF host gate reads a postconfiguration snapshot of
    # the server_names, not the freed cf->temp_pool. At worker_connections 64
    # the freed block is reused and a same-host URL-form crawl failed invalid.
    def t15(node):
        end = gz_end(node, "T15", "done")
        assert "fetched=3 " in end and "failed=0" in end, f"T15: end {end}"
        assert sorted(node.pages()) == pages3, f"T15: pages {node.pages()}"
        urls = [u for _, u in node.hits()]
        assert "/sitemap.xml" in urls, f"T15: sitemap not fetched {urls}"
        assert "not a literal server_name" not in node.log(), \
            "T15: the host gate refused the same-host sitemap"
        node.no_alert()

    _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
            "cache_turbo_warm_rate 50;",
            {"sitemap.xml": lambda n: n.urlset(pages3)}, t15,
            worker_connections=64)

    # T16 (WS-IT a, b): same-host warm then a client HIT; foreign hosts never
    # fetched. The warm fetch goes through the caching front; the origin log
    # is the proof of what was (not) requested. The extractor and the crawl
    # both match the host ASCII case-insensitively, so WARM.Test is fetched.
    def t16(node):
        end = gz_end(node, "T16", "done")
        assert "fetched=3 " in end and "dropped_doc=2 " in end, f"T16: end {end}"
        assert sorted(node.pages()) == ["/p/1", "/p/2", "/p/3"], \
            f"T16: pages {node.pages()}"
        assert not [u for _, u in node.hits() if "foreign" in u], \
            f"T16: a foreign-host loc was requested {node.hits()}"
        before = len(node.hits())
        for path in ("/p/1", "/p/2", "/p/3"):
            status, _, headers = fetch(node.front, path,
                                       headers={"Host": "warm.test"})
            assert status == 200 and headers.get("x-cache") == "HIT", \
                f"T16: client {path} not a HIT: {status} {headers}"
        assert len(node.hits()) == before, \
            f"T16: HITs reached the origin {node.hits()[before:]}"
        node.no_alert()

    def t16_files(n):
        text = n.urlset(["/p/1", "/p/2"])
        foreign = (f"<url><loc>http://WARM.Test:{n.front}/p/3</loc></url>"
                   f"<url><loc>http://evil.example:{n.front}/p/foreign1</loc></url>"
                   f"<url><loc>http://origin.test:{n.origin}/p/foreign2</loc></url>")
        return text.replace("</urlset>", foreign + "</urlset>")

    _wc_run(ng, unit("cache_turbo_warm_rate 50;"), {"sitemap.xml": t16_files}, t16,
            http_extra="    cache_turbo_zone name=wz 4m;\n",
            front_extra="        location /p/ { cache_turbo wz; "
            "cache_turbo_key $uri; cache_turbo_valid 60s; "
            f"proxy_pass http://127.0.0.1:{ng.port + PORT_OFFSETS['warm_crawl_origin']}; }}\n")

    # T17 (WS-IT g): hostile plain sitemaps refuse once and fetch no page.
    def t17(label: str, why: str):
        def body(node):
            gz_end(node, label, "sitemap_failed")
            assert not node.pages(), f"{label}: pages {node.pages()}"
            refusals = gz_errors(node, why)
            assert len(refusals) == 1, f"{label}: {why!r} lines {refusals}"
            assert len([x for x in node.log().splitlines() if "[error]" in x]) == 1, \
                f"{label}: more than one [error] line"
            node.no_alert()
        return body

    _wc_run(ng, unit("cache_turbo_warm_rate 50;"),
            {"sitemap.xml": lambda n: n.urlset(["/p/1"]).replace(
                "</urlset>", " " * (11 * 1024 * 1024) + "</urlset>")},
            t17("T17 oversize", "failed: too_large (Content-Length is larger than the cap"))

    _wc_run(ng, unit("cache_turbo_warm_rate 50;"),
            {"sitemap.xml": lambda n: n.urlset(["/p/1"]).replace(
                "<urlset", '<!DOCTYPE urlset [<!ENTITY x "y">]><urlset', 1)},
            t17("T17 doctype", "refused: DTD"))

    for case in ("path", "symlink"):
        with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
            root = pathlib.Path(directory)
            root.chmod(0o755)
            rel = "sitemap.xml" if case == "path" else "link.xml"
            node = _WcNode(ng, root,
                           f"cache_turbo_warm_sitemap {rel}; "
                           f"cache_turbo_warm_dir {root}/warm; "
                           "cache_turbo_warm_rate 50;")
            body = node.urlset([f"/p/{i}" for i in range(1, 4)])
            (root / "warm" / "sitemap.xml").write_text(body)
            (root / "outside.xml").write_text(body)
            (root / "warm" / "link.xml").symlink_to("../outside.xml")
            failed = True
            try:
                node.start()
                assert node.wait(lambda n=node: len(n.ends()) >= 1, 12), \
                    f"T9 {case}: no end line"
                time.sleep(0.5)
                end = node.ends()
                if case == "path":
                    assert sorted(node.pages()) == [f"/p/{i}" for i in range(1, 4)], \
                        f"T9 path: pages {node.pages()}"
                    assert len(end) == 1 and "result=done" in end[0] \
                        and "sitemaps=1 " in end[0], f"T9 path: end {end}"
                    assert not [u for _, u in node.hits() if u.endswith(".xml")], \
                        "T9 path: the origin was asked for a sitemap"
                else:
                    errors = [line for line in node.log().splitlines()
                              if "[error]" in line and "symlink in path" in line]
                    assert len(errors) == 1, f"T9 symlink: [error] lines {errors}"
                    assert not node.pages(), f"T9 symlink: pages {node.pages()}"
                    assert len(end) == 1 and "result=sitemap_failed" in end[0], \
                        f"T9 symlink: end {end}"
                node.no_alert()
                failed = False
            finally:
                node.close(failed)


def test_warm_sitemap_path_read_off_loop(ng: Nginx) -> None:
    """WS-PATH-READ-THREAD-RUNTIME, then WS-PATH-READ-WATCHDOG: the same
    held read once released at once (no watchdog alert) and once held past
    the fault build's 5 s alert window (exactly one watchdog [alert])."""
    _warm_sitemap_path_read_case(ng, False)
    _warm_sitemap_path_read_case(ng, True)


def _warm_sitemap_path_read_case(ng: Nginx, long_hold: bool) -> None:
    """WS-PATH-READ-THREAD-RUNTIME: a path-form warm_sitemap whose name carries
    the TEST_FAULTS ".delay-read" marker holds its read for as long as the
    sibling file "<name>.hold" exists (capped at about 20 s). With
    `aio threads=<pool>` in the declaring block the read runs in the pool, so
    the single worker serves an ordinary request while it is held, and the
    crawl completes once the test releases it; read inline (no pool) the
    same request is stuck behind the hold (the NC-INLINE control: drop the aio
    line and this fails). The hold is released by the test, so there is no
    timing window for an inline read to slip through. The hook reports through
    "<name>.held": one byte when the hold starts, a second when it ends, so the
    test requires exactly one byte around the probe (the hold was active the
    whole time) and two once released; a leftover byte proves nothing."""
    import tempfile

    pages = ["/p/t1", "/p/t2"]
    with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        node = _WcNode(ng, root,
                       "cache_turbo_warm_sitemap sitemap.delay-read.xml; "
                       f"cache_turbo_warm_dir {root}/warm; "
                       "cache_turbo_warm_rate 50;"
                       " aio threads=wcpool;",
                       workers=1,
                       main_extra="thread_pool wcpool threads=1 "
                                  "max_queue=64;\n")
        (root / "warm" / "sitemap.delay-read.xml").write_text(
            node.urlset(pages))
        hold = root / "warm" / "sitemap.delay-read.xml.hold"
        held = root / "warm" / "sitemap.delay-read.xml.held"
        # The test owns the acknowledgement file: world-writable so a worker
        # dropped to an unprivileged uid can write it without needing write
        # access to the warm directory.
        held.write_text("")
        held.chmod(0o666)
        hold.write_text("")
        failed = True
        try:
            node.start()
            assert node.wait(lambda: len(node.starts()) >= 1, 15), \
                "no crawl start line"
            # The hook writes one byte once the read is in flight, a second
            # one when the hold ends.
            assert node.wait(lambda: held.stat().st_size >= 1, 10), (
                "the read never acknowledged the hold: the fault hook is "
                "inert or the read never started")
            assert held.stat().st_size == 1, (
                "the hold had already ended before the probe: the loop was "
                "stalled and the read was not off the event loop")
            t0 = time.monotonic()
            try:
                status, _, _ = fetch(node.front, "/probe", timeout=5)
            except (TimeoutError, OSError, urllib.error.URLError) as exc:
                raise AssertionError(
                    f"probe failed during the held sitemap read ({exc}): "
                    "the loop was stalled (read not off the event loop)") from None
            probe = time.monotonic() - t0
            assert status == 200, f"probe status {status}"
            print(f"  read-thread probe latency {probe:.3f}s")
            assert probe < 3.0, (
                f"request took {probe:.2f}s during the held sitemap read: "
                "the loop was stalled (read not off the event loop)")
            assert held.stat().st_size == 1, (
                "the hold ended while the probe was served: the loop was "
                "stalled and the read was not off the event loop")
            assert hold.exists(), "the hold vanished before the test released it"
            assert not node.ends() and not node.pages(), (
                "the crawl moved on while the read was held: "
                "the fault hook is inert")
            def watchdog() -> list[str]:
                return [line for line in node.log().splitlines()
                        if "[alert]" in line
                        and "threaded read still running after" in line]

            if long_hold:
                # WS-PATH-READ-WATCHDOG: the read outlives the (fault build)
                # alert window: one alert, nothing released or finished.
                assert node.wait(lambda: len(watchdog()) >= 1, 12), \
                    "no watchdog alert for a read held past the window"
                time.sleep(1.0)
                assert len(watchdog()) == 1, f"watchdog lines {watchdog()}"
                assert "sitemap.delay-read.xml" in watchdog()[0] \
                    and 'server "warm.test"' in watchdog()[0], watchdog()
                assert held.stat().st_size == 1 and not node.ends(), (
                    "the watchdog released or finished the read in flight")
            else:
                assert not watchdog(), f"early watchdog {watchdog()}"
            hold.unlink()
            assert node.wait(lambda: len(node.ends()) >= 1, 15), \
                "crawl never ended after the threaded read"
            assert "result=done" in node.ends()[0], node.ends()
            assert held.stat().st_size == 2, (
                "the hook never reported the end of the hold")
            assert sorted(node.pages()) == pages, f"pages {node.pages()}"
            time.sleep(0.5)
            if long_hold:
                assert len(watchdog()) == 1, f"watchdog lines {watchdog()}"
                others = [line for line in node.log().splitlines()
                          if re.search(r"\[(alert|crit)\]", line)
                          and line not in watchdog()]
                assert not others, f"other alert/crit: {others[:5]}"
            else:
                node.no_alert()
            failed = False
        finally:
            hold.unlink(missing_ok=True)
            held.unlink(missing_ok=True)
            node.close(failed)


def test_warm_crawl_lifecycle(ng: Nginx) -> None:
    """WS-SCHEDULER: the crawl across time and process lifecycle. T5 interval
    + fresh: warm_interval 2s re-crawls, the second crawl finds every page
    already cached (fresh=3) and the origin sees no new page hit. T6 reload:
    one more crawl after SIGHUP (reason=start, new generation, new elected
    line), each page hit twice. T7 aborted reload: a reload that fails to bind
    a held loopback port leaves the running cycle current, so interval crawls
    continue from the same owner at the same generation (no superseded). T8
    quit with a page in flight: SIGQUIT is honoured within 3 s, the crawl ends
    result=aborted, no [alert]/[crit]."""
    import socket

    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    hold_port = ng.port + PORT_OFFSETS["warm_crawl_hold"]
    reload_port = ng.port + PORT_OFFSETS["warm_crawl_reload_hold"]
    unit = (f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
            "cache_turbo_warm_rate 50;")
    sitemap = {"sitemap.xml": lambda n: n.urlset([f"/p/{i}" for i in range(1, 4)])}

    def t5(node):
        assert node.wait(lambda: len(node.ends()) >= 2, 12), \
            f"T5: ends {node.ends()}"
        end = node.ends()
        assert "fresh=0 " in end[0] and "fetched=3 " in end[0], f"T5: first {end[0]}"
        assert "fresh=3 " in end[1], f"T5: second {end[1]}"
        assert "reason=interval" in node.log(), "T5: no interval start"
        assert sorted(node.pages()) == [f"/p/{i}" for i in range(1, 4)], \
            f"T5: pages {node.pages()}"
        node.no_alert()

    _wc_run(ng, unit + " cache_turbo_warm_interval 2s;", sitemap, t5,
            http_extra="    cache_turbo_zone name=wz 4m;\n",
            front_extra="        location /p/ { cache_turbo wz; "
            "cache_turbo_key $uri; cache_turbo_valid 60s; "
            f"proxy_pass http://127.0.0.1:{ng.port + PORT_OFFSETS['warm_crawl_origin']}; }}\n")

    def t6(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 12), "T6: no first crawl"
        before = len(node.ends())
        os.kill(node.master, signal.SIGHUP)
        assert node.wait(lambda: len(node.ends()) >= before + 1, 12), \
            "T6: no crawl after reload"
        time.sleep(0.5)
        starts = node.starts()
        assert len(starts) == 2, f"T6: starts {starts}"
        assert [s[1] for s in starts] == ["reason=start gen=1", "reason=start gen=2"], \
            f"T6: starts {starts}"
        assert len(node.elected()) == 2 and node.elected()[1][1] == "2", \
            f"T6: elected {node.elected()}"
        pages = node.pages()
        assert all(pages.count(f"/p/{i}") == 2 for i in range(1, 4)) \
            and len(pages) == 6, f"T6: pages {pages}"
        node.no_alert()

    _wc_run(ng, unit, sitemap, t6)

    def t7(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 12), "T7: no first crawl"
        blocker = socket.socket()
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", reload_port))
        blocker.listen(1)
        try:
            node.root.joinpath("nginx.conf").write_text(node.conf_text.replace(
                f"listen 127.0.0.1:{node.front};",
                f"listen 127.0.0.1:{node.front};\n"
                f"        listen 127.0.0.1:{reload_port};"))
            os.kill(node.master, signal.SIGHUP)
            assert node.wait(lambda: "still could not bind" in node.log(), 20), \
                "T7: the reload did not fail on the held port"
            mark = len(node.ends())
            assert node.wait(lambda: len(node.ends()) >= mark + 2, 12), \
                f"T7: interval crawls stopped after the failed reload: {node.ends()}"
        finally:
            blocker.close()
        starts = node.starts()
        assert {s[1].split()[1] for s in starts} == {"gen=1"}, f"T7: starts {starts}"
        assert len(node.elected()) == 1, f"T7: elected {node.elected()}"
        assert len({s[0] for s in starts}) == 1, f"T7: pids {starts}"
        assert "superseded" not in node.log(), "T7: a crawl was superseded"
        assert not [e for e in node.ends() if "result=done" not in e], \
            f"T7: ends {node.ends()}"
        node.no_alert()

    _wc_run(ng, unit + " cache_turbo_warm_interval 2s;", sitemap, t7)

    import threading

    held: list = []
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", hold_port))
    server.listen(8)

    def accept():
        while True:
            try:
                held.append(server.accept()[0])
            except OSError:
                return

    acceptor = threading.Thread(target=accept, daemon=True)
    acceptor.start()

    def t8(node):
        assert node.wait(lambda: len(held) == 1, 10), "T8: page never in flight"
        time.sleep(0.3)
        assert node.ends() == [], f"T8: crawl ended early {node.ends()}"
        elapsed = node.quit()
        assert elapsed <= 3.0, f"T8: master needed {elapsed:.2f}s to quit"
        end = node.ends()
        assert len(end) == 1 and "result=aborted" in end[0], f"T8: ends {end}"
        node.no_alert()

    try:
        _wc_run(ng, unit, {"sitemap.xml": lambda n: n.urlset(["/p/1", "/p/slow", "/p/3"])},
                t8, front_extra="        location = /p/slow "
                f"{{ proxy_pass http://127.0.0.1:{hold_port}; }}\n")
    finally:
        # close() alone does not wake accept(), and the port would stay in
        # use for the next test
        server.shutdown(socket.SHUT_RDWR)
        acceptor.join(5)
        server.close()
        for conn in held:
            conn.close()
    assert not acceptor.is_alive(), "T8: the holding server did not stop"


def test_warm_crawl_shared_rate(ng: Nginx) -> None:
    """CT-CRAWL-RATE-MINUSES: twelve sitemaps, each in its own server block
    with cache_turbo_warm_rate 10 and one cache zone, share that rate. In any
    second the nginx sees at most 11 crawler requests (10, plus one for log
    jitter) and the origin no more, sitemap fetches included, and every page
    is fetched. T1: a start crawl sends 36 requests in all and each page
    reaches the origin once. T2: a reload in the middle of the crawl keeps the
    rate across the old and the new worker, and the new crawls all finish."""
    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    origin = ng.port + PORT_OFFSETS["warm_crawl_origin"]
    sites, limit = 12, 11
    extra = ("    cache_turbo_zone name=wz 4m;\n"
             "    log_format f '$msec $request_time $host$request_uri';\n"
             + "".join(
                 f"    server {{\n        listen 127.0.0.1:{front};\n"
                 f"        server_name s{i}.test;\n"
                 "        access_log front.log f;\n"
                 "        cache_turbo_warm_sitemap "
                 f"http://s{i}.test:{front}/s{i}.xml;\n"
                 "        cache_turbo_warm_rate 10;\n"
                 f"        location / {{ proxy_pass http://127.0.0.1:{origin}; }}\n"
                 "        location /p/ { cache_turbo wz; cache_turbo_key $uri; "
                 "cache_turbo_valid 60s; "
                 f"proxy_pass http://127.0.0.1:{origin}; }}\n    }}\n"
                 for i in range(sites)))
    pages = sorted(f"/p/{i}/{k}" for i in range(sites) for k in (1, 2))
    files = {f"s{i}.xml": (
        '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns='
        '"http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(f"<url><loc>http://s{i}.test:{front}/p/{i}/{k}</loc></url>"
                  for k in (1, 2)) + "</urlset>") for i in range(sites)}

    def busiest(times: list[float]) -> int:
        times = sorted(times)
        return max(sum(1 for t in times if start <= t < start + 1.0)
                   for start in times)

    def front_times(node) -> list[float]:
        # when each request arrived: $msec is the time it was logged, and
        # slow answers on a loaded host would bunch those up
        path = node.root / "front.log"
        return [float(f[0]) - float(f[1]) for f in
                (line.split() for line in
                 (path.read_text().splitlines() if path.exists() else []))]

    def rate_held(node, label: str) -> None:
        seen = busiest(front_times(node))
        assert seen <= limit, f"{label}: {seen} crawler requests in one second"
        seen = busiest([t for t, _ in node.hits()])
        assert seen <= limit, f"{label}: {seen} origin requests in one second"

    def t1(node):
        assert node.wait(lambda: len(node.ends()) >= sites, 30), \
            f"T1: ends {node.ends()}"
        time.sleep(0.5)
        end = node.ends()
        assert len(end) == sites and all(
            "result=done" in e and "fetched=2 " in e for e in end), \
            f"T1: ends {end}"
        assert sorted(node.pages()) == pages, f"T1: pages {node.pages()}"
        assert len(front_times(node)) == len(node.hits()) == 3 * sites, \
            f"T1: {len(front_times(node))} requests, {len(node.hits())} at origin"
        rate_held(node, "T1")
        node.no_alert()

    _wc_run(ng, "", files, t1, http_extra=extra)

    def t2(node):
        assert node.wait(lambda: len(front_times(node)) >= 15, 20), \
            "T2: the first crawl did not get going"
        os.kill(node.master, signal.SIGHUP)

        def done() -> int:
            return sum("result=done" in e for e in node.ends())

        assert node.wait(lambda: done() >= sites, 30), f"T2: ends {node.ends()}"
        time.sleep(0.5)
        end = node.ends()
        assert done() == sites and len(end) == 2 * sites, f"T2: ends {end}"
        assert sorted(set(node.pages())) == pages, f"T2: pages {node.pages()}"
        assert len({s[0] for s in node.starts()}) == 2, \
            f"T2: one worker did both crawls: {node.starts()}"
        rate_held(node, "T2")
        node.no_alert()

    _wc_run(ng, "", files, t2, http_extra=extra)


def _wc_completion_stamp_matches(stamp: str, timestamp: int) -> bool:
    """Compare the exported epoch to nginx's offset-free log time within one second."""
    from datetime import datetime

    return any(datetime.fromtimestamp(timestamp + offset).strftime("%Y/%m/%d %H:%M:%S") == stamp
               for offset in (-1, 0, 1))


def test_warm_crawl_metrics(ng: Nginx) -> None:
    """Completions accumulate across reloads and agree in every stats format."""
    import tempfile

    contract = json.loads((pathlib.Path(__file__).resolve().parents[2] / "tests" /
                           "stats-contract.json").read_text())
    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    origin = ng.port + PORT_OFFSETS["warm_crawl_origin"]
    hold = ng.port + PORT_OFFSETS["warm_crawl_hold"]
    unit = (f"cache_turbo_warm_sitemap http://warm.test:{front}/complete.xml; "
            "cache_turbo_warm_rate 2; cache_turbo_warm_max 10;")

    def body(node, sitemaps):
        zero = crawler_values(contract)
        expected = crawler_values(contract)
        config = node.root / "nginx.conf"
        host = {"Host": "warm.test"}
        end_lines = re.compile(
            r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*warm crawl of .* "
            r"ended: result=(\w+).* time=(\d+)ms$", re.MULTILINE)

        def scrape():
            status, text, _ = fetch(front, "/_stats", host)
            assert status == 200
            return json.loads(text)["crawler"]

        def reload(conf):
            config.write_text(conf)
            os.kill(node.master, signal.SIGHUP)

        def expect_run(number, result, fetched=0, fresh=0, failed=0, cap=0, doc=0):
            assert node.wait(lambda: len(node.ends()) >= number, 15), node.ends()
            ends = end_lines.findall(node.log())
            assert len(ends) == number and ends[-1][1] == result, ends
            stamp, _, milliseconds = ends[-1]
            expected["runs"][result] += 1
            expected["pages_fetched"] += fetched
            expected["pages_fresh"] += fresh
            expected["fetch_failures"] += failed
            expected["items_dropped_cap"] += cap
            expected["items_dropped_doc"] += doc
            actual = scrape()
            timestamp = actual["last_completed_timestamp_seconds"]
            assert _wc_completion_stamp_matches(stamp, timestamp), (timestamp, stamp)
            expected["last_completed_timestamp_seconds"] = timestamp
            expected["last_duration_ms"] = int(milliseconds)
            assert actual == expected, (actual, expected)

        assert node.wait(lambda: sitemaps.seen("/complete.xml"), 10), "no startup sitemap fetch"
        assert fetch(front, "/p/prewarm", host)[0] == 200
        assert scrape() == zero
        sitemaps.holds["/complete.xml"].set()
        expect_run(1, "done", fetched=2, fresh=1, failed=1, doc=1)
        first_timestamp = expected["last_completed_timestamp_seconds"]
        first_duration = expected["last_duration_ms"]
        capped = node.conf_text.replace("/complete.xml;", "/capped.xml;").replace(
            "cache_turbo_warm_rate 2;", "cache_turbo_warm_rate 20;").replace(
            "cache_turbo_warm_max 10;", "cache_turbo_warm_max 1;")
        assert node.wait(lambda: int(time.time()) > first_timestamp, 5), \
            "wall clock did not advance beyond the first completion"
        reload(capped)
        assert node.wait(lambda: sitemaps.seen("/capped.xml"), 10), "no capped sitemap fetch"
        # A monotonic wait inside the second crawl gives it a strictly longer
        # duration than the first, with room for millisecond clock granularity.
        delay = (first_duration + 25) / 1000
        assert delay < 40, "first crawl too slow for the held sitemap fixture"
        time.sleep(delay)
        sitemaps.holds["/capped.xml"].set()
        expect_run(2, "cap", fetched=1, fresh=1, cap=2)
        assert expected["last_completed_timestamp_seconds"] != first_timestamp
        assert expected["last_duration_ms"] > first_duration

        reload(capped.replace("/capped.xml;", "/missing.xml;"))
        expect_run(3, "sitemap_failed")
        assert fetch(front, "/p/other", host)[0] == 200
        assert scrape() == expected, "ordinary requests must not update crawler totals"
        for path, headers, openmetrics in (
                ("/_stats?format=prometheus", host, False),
                ("/_stats", host | {"Accept": "application/openmetrics-text"}, True)):
            status, text, _ = fetch(front, path, headers)
            wire = "".join(crawler_exposition(contract, expected, openmetrics=openmetrics))
            assert status == 200 and text.endswith(wire + ("# EOF\n" if openmetrics else ""))

        reload(node.conf_text + "\nno_such_crawler_test_directive;\n")
        assert node.wait(lambda: 'unknown directive "no_such_crawler_test_directive"' in node.log(), 10)
        assert scrape() == expected, "rejected reload changed the snapshot"
        reload(node.conf_text.replace(unit, ""))
        assert node.wait(lambda: scrape() == zero, 10), "removed crawler mapping did not report zero"
        expected.update(crawler_values(contract))
        reload(node.conf_text)
        expect_run(4, "done", fetched=2, fresh=2, failed=1, doc=1)

    with tempfile.TemporaryDirectory(prefix="wsc-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        node = _WcNode(
            ng, root, unit, http_extra="    cache_turbo_zone name=wz 4m;\n",
            origin_extra='        location = /p/fail { return 503 "failed"; }\n',
            front_extra=("        location /_stats { cache_turbo_admin wz; }\n"
                         "        location /p/ { cache_turbo wz; cache_turbo_key $uri; "
                         "cache_turbo_valid 60s; "
                         f"proxy_pass http://127.0.0.1:{origin}; }}\n"
                         "        location ~ ^/(complete|capped)\\.xml$ "
                         f"{{ proxy_pass http://127.0.0.1:{hold}; }}\n"))
        complete = node.urlset(["/p/prewarm", "/p/new", "/p/fail", "/foreign"])
        sitemaps = _WfOrigin(hold, held_bodies={
            "/complete.xml": complete.replace(f"{node.host}/foreign", "http://other.test/foreign").encode(),
            "/capped.xml": node.urlset(["/p/prewarm", "/p/cap-b", "/p/cap-c"]).encode(),
        })
        failed = True
        try:
            node.start()
            body(node, sitemaps)
            failed = False
        finally:
            sitemaps.stop()
            node.close(failed)


def test_warm_crawl_min_uses(ng: Nginx) -> None:
    """CT-CRAWL-RATE-MINUSES: a crawled page is stored at its first fetch,
    also with cache_turbo_min_uses above 1. A sitemap of 10 pages costs the
    origin 10 page fetches, and the first visitor of each page gets a HIT:
    min_uses 2 with cache_turbo_lock on and off, the aggressive preset alone,
    a page made in a named location, and min_uses 1 as the control. A page
    that is not in the sitemap keeps the min_uses rule."""
    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    origin = ng.port + PORT_OFFSETS["warm_crawl_origin"]
    unit = (f"cache_turbo_warm_sitemap http://warm.test:{front}/sitemap.xml; "
            "cache_turbo_warm_rate 50;")
    zone = "    cache_turbo_zone name=wz 4m;\n"
    pages = [f"/p/{i}" for i in range(10)]
    files = {"sitemap.xml": lambda n: n.urlset(pages)}

    def cached(rest: str) -> str:
        return ("cache_turbo wz; cache_turbo_key $uri; "
                f"cache_turbo_valid 60s; {rest} "
                f"proxy_pass http://127.0.0.1:{origin};")

    def scenario(label: str, places: str, needed: int) -> None:
        def body(node):
            assert node.wait(lambda: len(node.ends()) >= 1, 15), \
                f"{label}: no end line"
            assert "result=done" in node.ends()[0] \
                and "fetched=10 " in node.ends()[0], f"{label}: {node.ends()}"
            state = [fetch(front, page, {"Host": "warm.test"})[2].get("x-cache")
                     for page in pages]
            time.sleep(0.3)
            assert sorted(node.pages()) == pages and state == ["HIT"] * 10, \
                f"{label}: {len(node.pages())} origin fetches, visitors {state}"

            state = [fetch(front, "/p/other", {"Host": "warm.test"})[2]
                     .get("x-cache") for _ in range(needed + 1)]
            time.sleep(0.3)
            assert state[-1] == "HIT" and "HIT" not in state[:-1], \
                f"{label}: page outside the sitemap {state}"
            assert node.pages().count("/p/other") == needed, \
                f"{label}: {node.pages().count('/p/other')} fetches"
            node.no_alert()

        _wc_run(ng, unit, files, body, http_extra=zone,
                front_extra=f"        {places}\n")

    for label, rest, needed in (
            ("min_uses 1", "cache_turbo_min_uses 1;", 1),
            ("min_uses 2, lock on",
             "cache_turbo_min_uses 2; cache_turbo_lock on;", 2),
            ("min_uses 2, lock off",
             "cache_turbo_min_uses 2; cache_turbo_lock off;", 2),
            ("preset aggressive", "cache_turbo_preset aggressive;", 2)):
        scenario(label, f"location /p/ {{ {cached(rest)} }}", needed)

    scenario("named location",
             "location /p/ { try_files /none @app; } "
             f"location @app {{ {cached('cache_turbo_min_uses 2;')} }}", 2)


def test_warm_crawl_mark_private(ng: Nginx) -> None:
    """CT-CRAWL-RATE-MINUSES: the mark that lets a crawled page past
    cache_turbo_min_uses stays inside nginx. The origin, a server of its own
    here, gets it in no request, the server block's access log never holds it
    and no response carries it. A visitor who sends the crawler's user agent
    and a mark of his own, in any place among his headers, is counted like
    anyone else: his page is stored at the second miss."""
    import http.server
    import threading

    front = ng.port + PORT_OFFSETS["warm_crawl_front"]
    hold = ng.port + PORT_OFFSETS["warm_crawl_hold"]
    agent = "cache-turbo-warm (ngx_http_cache_turbo_module)"
    mark = "x-cache-turbo-warm-mark"
    seen: list[tuple[str, dict]] = []
    guesses: set[str] = set()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.path,
                         {k.lower(): v for k, v in self.headers.items()}))
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"page\n")

        def log_message(self, *args) -> None:
            pass

    def count(path: str) -> int:
        return sum(p == path for p, _ in seen)

    def body(node):
        assert node.wait(lambda: len(node.ends()) >= 1, 15), "no end line"
        assert "result=done" in node.ends()[0], f"end {node.ends()}"
        crawled = [h for p, h in seen if p.startswith("/p/")]
        assert len(crawled) == 3 and all(
            h.get("user-agent") == agent for h in crawled), f"origin {seen}"

        for i in range(3):
            headers = fetch(front, f"/p/{i}", {"Host": "warm.test"})[2]
            assert headers.get("x-cache") == "HIT", f"/p/{i}: {headers}"
            assert mark not in headers, f"/p/{i}: {headers}"

        ua = ("User-Agent", agent)
        other = ("X-Other", "1")
        filler = [(f"X-Fill-{i}", "1") for i in range(25)]

        def forge(value: str) -> tuple[str, str]:
            guesses.add(value)
            return ("X-Cache-Turbo-Warm-Mark", value)

        for path, forged in (
                ("/p/zeros", [ua, forge("0" * 32)]),
                ("/p/letters", [ua, forge("f" * 32)]),
                ("/p/empty", [ua, forge("")]),
                ("/p/first", [forge("1" * 32), ua, other]),
                ("/p/middle", [ua, forge("2" * 32), other]),
                ("/p/twice", [forge("3" * 32), ua, forge("4" * 32)]),
                ("/p/late", [ua, *filler, forge("5" * 32)])):
            state = []
            for headers in (forged, [], []):
                got = fetch_dup(front, path, headers)[2]
                assert mark not in got, f"{path}: {got}"
                state.append(got.get("x-cache"))
            assert state[2] == "HIT" and "HIT" not in state[:2] \
                and count(path) == 2, \
                f"{path}: {state}, {count(path)} origin fetches"

        # a location without a cache gets no mark either
        fetch_dup(front, "/plain", [ua, forge("0" * 32)])
        assert count("/plain") == 1 and count("/n/1") == 1, f"origin {seen}"

        # what a visitor sent himself may pass; nothing else may
        carried = [p for p, h in seen
                   if mark in h and h[mark] not in guesses]
        carried += [p for p, h in seen if mark in h and p in
                    ("/p/0", "/p/1", "/p/2", "/n/1", "/p/zeros")]
        assert not carried, f"the origin got the mark: {carried}"

        time.sleep(0.3)
        logged = [line.split("|", 1) for line in
                  (node.root / "mark.log").read_text().splitlines()]
        assert {"/p/0", "/p/1", "/p/2", "/n/1"} <= {p for p, _ in logged}, \
            f"access log {logged}"
        got = [(p, v) for p, v in logged
               if v != "-" and not set(v.split(", ")) <= guesses]
        assert not got, f"the access log got the mark: {got}"
        node.no_alert()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", hold), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _wc_run(ng, f"cache_turbo_warm_sitemap http://warm.test:{front}"
                "/sitemap.xml; cache_turbo_warm_rate 50;",
                {"sitemap.xml": lambda n: n.urlset(
                    ["/p/0", "/p/1", "/p/2", "/n/1"])},
                body, http_extra=(
                    "    cache_turbo_zone name=wz 4m;\n"
                    "    log_format mk "
                    "'$request_uri|$http_x_cache_turbo_warm_mark';\n"),
                front_extra=(
                    "        access_log mark.log mk;\n"
                    "        location /p/ { cache_turbo wz; "
                    "cache_turbo_key $uri; cache_turbo_valid 60s; "
                    "cache_turbo_min_uses 2; "
                    f"proxy_pass http://127.0.0.1:{hold}; }}\n"
                    "        location /n/ { "
                    f"proxy_pass http://127.0.0.1:{hold}; }}\n"
                    "        location /plain { "
                    f"proxy_pass http://127.0.0.1:{hold}; }}\n"))
    finally:
        server.shutdown()
        server.server_close()


def test_warm_fetch_anonymous_after_client_cookie(ng: Nginx) -> None:
    """WS-FETCH: the warm fetch is anonymous. Generation 1 has no trigger;
    a client GET with Cookie and Authorization reaches the origin carrying
    both. After a SIGHUP generation 2 adds the page trigger: the fetch the
    origin then sees has no Cookie or Authorization, Host is the
    server_name, the User-Agent is the fixed warm agent and the connection
    is closed."""
    import signal
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    node = ng.port + PORT_OFFSETS["warm_fetch_node"]
    org = ng.port + PORT_OFFSETS["warm_fetch_origin"]

    def config(root: pathlib.Path, trigger: str) -> str:
        return (f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
                f"worker_processes 1;\nerror_log {root}/error.log notice;\n"
                "events {}\nhttp {\n    access_log off;\n"
                + _wf_server("wf-anon.test", node, org, trigger) + "}\n")

    with tempfile.TemporaryDirectory(prefix="wsf-anon-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        origin = _WfOrigin(org)
        process = None
        failed = True
        try:
            process = _wf_start(ng, root, config(root, ""), node)
            status, _, _ = fetch(node, "/client", {
                "Host": "wf-anon.test", "Cookie": "session=secret",
                "Authorization": "Bearer secret"})
            assert status == 200, f"client request status {status}"
            seen = origin.seen("/client")
            assert seen and seen[0].get("cookie") == "session=secret" \
                and seen[0].get("authorization") == "Bearer secret", \
                f"client credentials did not reach the origin: {seen}"
            assert not origin.seen("/anon-fetch"), "fetch ran without a trigger"

            (root / "nginx.conf").write_text(config(
                root, "        cache_turbo_test_warm_fetch page /anon-fetch;"))
            process.send_signal(signal.SIGHUP)
            deadline = time.time() + 15
            while time.time() < deadline and not origin.seen("/anon-fetch"):
                time.sleep(0.05)
            fetched = origin.seen("/anon-fetch")
            assert fetched, "generation 2 never fetched /anon-fetch"
            h = fetched[0]
            assert "cookie" not in h, f"warm fetch carried Cookie: {h}"
            assert "authorization" not in h, f"warm fetch carried Authorization: {h}"
            assert h["host"] == "wf-anon.test", f"Host {h['host']!r}"
            assert h["user-agent"] == _WF_UA, f"User-Agent {h['user-agent']!r}"
            assert h["x-wf-conn"] == "close", f"Connection {h['x-wf-conn']!r}"
            failed = False
        finally:
            origin.stop()
            if process is not None:
                _stop_admin_server(process)
            if failed:
                log = root / "error.log"
                print("warm fetch anon error.log tail:\n"
                      + (log.read_text(errors="replace")[-3000:]
                         if log.exists() else "<none>"))


def test_warm_strips_key_cookie(ng: Nginx, origin: Origin) -> None:
    """B-S4: a warm subrequest fetches ANONYMOUSLY even when the admin POST
    carries a segment/key cookie.

    ngx_http_subrequest copies headers_in shallowly, so the warm sr inherits the
    admin request's Cookie header. On a preset location (magento here) that would
    (a) fold X-Magento-Vary into the cache key -> the warmed body lands under a
    SEGMENTED key no cookieless visitor reaches (wasted warm), and (b) forward the
    cookie upstream -> the origin returns that segment's private body. warm_one
    now strips every Cookie from the sr, so both the key and the upstream request
    are the cookieless anonymous variant.

    Negative control: without the strip, (a) makes the cookieless GET below a MISS
    (asserted HIT), and (b) leaks the cookie into the served body (asserted absent).
    """
    import json
    uri = "/mg/ckecho-warm"
    seg = {"Cookie": "X-Magento-Vary=deadbeefdeadbeefdeadbeefdeadbeef"}
    base = origin.hits_for("ckecho-warm")
    s, b, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST", headers=seg)
    assert s == 200, f"warm status: {s} {b!r}"
    assert json.loads(b)["warmed"] == 1, f"warm body: {b!r}"
    assert wait_for(lambda: origin.hits_for("ckecho-warm") == base + 1), \
        "warm subrequest never reached origin"
    time.sleep(0.2)                     # let the store settle
    after = origin.hits_for("ckecho-warm")

    # (a) the cookieless anonymous lookup HITs the warmed entry -> key went anon.
    s2, body2, h2 = fetch(ng.port, uri)          # no cookie
    assert s2 == 200
    assert h2.get("x-cache") == "HIT", \
        ("warm keyed to the X-Magento-Vary segment, not the anonymous bucket a "
         f"cookieless visitor looks up (X-Cache={h2.get('x-cache')})")
    assert origin.hits_for("ckecho-warm") == after, \
        f"the anonymous GET hit origin instead of the warm entry ({origin.hits_for('ckecho-warm')} vs {after})"

    # (b) the served (warm-stored) body proves the origin saw NO cookie -> no leak.
    assert "cookie=[none]" in body2, \
        f"warm forwarded the operator cookie to origin (leak): {body2!r}"
    assert "X-Magento-Vary" not in body2, \
        f"warm leaked the segment cookie into the anonymous entry: {body2!r}"


def test_admin_warm_rebuilds_headers_from_allowlist(
        ng: Nginx, origin: Origin) -> None:
    """ADMIN-WARM-AUTH-FORWARD: an authenticated admin POST must create a
    credential-free warm GET. Host and User-Agent are the only inherited
    request headers allowed through; Host remains part of the default key.

    Named negative control: change warm_rebuild_headers() to copy the parent's
    complete headers list. This test must fail at ``admin warm forwarded
    Authorization`` (and the other credential assertions), while the unmutated
    build passes and serves the anonymous follow-up as a HIT.
    """
    import json

    tag = f"hdrecho-warm-{time.time()}"
    uri = f"/warmhdr/{tag}"
    allowed_host = "warm-admin.example"
    allowed_ua = "cache-turbo-warm-test/1.0"
    admin_headers = {
        "Host": allowed_host,
        "User-Agent": allowed_ua,
        "Authorization": "Bearer test-admin-credential",
        "Proxy-Authorization": "Basic dGVzdDp0ZXN0",
        "Cookie": "admin_session=test-only",
        "X-Admin-Token": "test-only-token",
    }

    base = origin.hits_for(tag)
    s, body, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST",
                       headers=admin_headers)
    assert s == 200, f"warm status: {s} {body!r}"
    assert json.loads(body)["warmed"] == 1, f"warm body: {body!r}"
    assert wait_for(lambda: origin.hits_for(tag) == base + 1), \
        "credential-bearing admin warm never reached origin"
    time.sleep(0.2)

    s2, cached, h2 = fetch(
        ng.port, uri, headers={"Host": allowed_host, "User-Agent": allowed_ua})
    assert s2 == 200
    assert h2.get("x-cache") == "HIT", \
        f"anonymous follow-up was not a HIT (X-Cache={h2.get('x-cache')})"
    assert origin.hits_for(tag) == base + 1, \
        "anonymous follow-up reached origin instead of the warm entry"

    assert f"host=[{allowed_host}]" in cached, \
        f"admin warm did not preserve Host: {cached!r}"
    assert f"ua=[{allowed_ua}]" in cached, \
        f"admin warm did not preserve User-Agent: {cached!r}"
    assert "auth=[none]" in cached, \
        f"admin warm forwarded Authorization: {cached!r}"
    assert "proxy-auth=[none]" in cached, \
        f"admin warm forwarded Proxy-Authorization: {cached!r}"
    assert "cookie=[none]" in cached, \
        f"admin warm forwarded Cookie: {cached!r}"
    assert "admin-token=[none]" in cached, \
        f"admin warm forwarded an application credential: {cached!r}"

    # Host is a boundary, not decorative forwarding: the same URI under a
    # different virtual host must not reach the warmed host's cache entry.
    s3, body3, other = fetch(
        ng.port, uri, headers={"Host": "other.example"})
    assert s3 == 200, f"alternate host request failed: {s3} {body3!r}"
    assert other.get("x-cache") != "HIT", \
        "warm entry crossed the default cache key's Host boundary"
    assert origin.hits_for(tag) == base + 2, \
        "alternate host did not fetch its own cache-key entry"
    assert "host=[other.example]" in body3, \
        f"alternate Host was not forwarded to origin: {body3!r}"


def test_l2_write_through(ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """P4: a store writes through to L2. After caching /l2/<k>, the blob is
    present in Redis under the expected key, carries a PX TTL, and contains the
    actual response body bytes."""
    uri = "/l2/store"
    redis.cli("DEL", l2_key(uri))
    s, body, h = fetch(ng.port, uri)               # miss -> origin -> store
    assert s == 200, f"l2 store status {s}"
    assert "x-cache" not in h, "first request should be a miss"

    key = l2_key(uri)
    # write-through is async/fire-and-forget; give it a moment to land
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        f"L2 key {key} never appeared in Redis"

    pttl = int(redis.cli("PTTL", key))
    # PX applied: a positive TTL no larger than the stale window (valid*4 = 120s)
    assert 0 < pttl <= 120_000, f"unexpected PTTL {pttl}"

    strlen = int(redis.cli("STRLEN", key))
    assert strlen > len(body), f"stored blob ({strlen}B) smaller than body"

    raw = redis.cli("--no-raw", "GET", key)
    assert "gen-" in raw, f"stored blob missing response body: {raw[:80]!r}"

    # L1 still serves the hit (L2 write-through must not disturb the hot path)
    _, b2, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT" and b2 == body, "L1 hit broken after L2 set"




def test_l2_keepalive_reuse(ng: Nginx, origin: Origin,
                            redis: RedisServer) -> None:
    """v15: the keepalive pool reuses Redis connections across L2 ops. A burst
    of distinct-URI misses opens one L2 GET + one L2 SET each. Under /l2ka/
    (keepalive=4) the pool reuses connections, so Redis accepts far fewer new
    connections than the same burst under /l2/ (no keepalive), where every op
    dials a fresh socket and closes it."""
    n = 60
    stamp = time.time()

    def burst(prefix: str) -> int:
        before = _redis_conns_received(redis)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            # 4 concurrent (<= pool cap) so reuse can dominate; unique keys so
            # every request is an L1+L2 miss (GET then write-through SET).
            list(ex.map(lambda i: fetch(ng.port, f"{prefix}ka-{stamp}-{i}"),
                        range(n)))
        # let the fire-and-forget SETs complete + pooled conns settle
        time.sleep(0.6)
        return _redis_conns_received(redis) - before

    off = burst("/l2/")      # no keepalive: ~2N fresh connections
    on = burst("/l2ka/")     # keepalive on: a small bounded number, then reuse

    assert off > n, f"no-keepalive baseline too low ({off}); expected > {n}"
    assert on * 2 < off, \
        f"keepalive did not cut Redis connection churn (on={on}, off={off})"

    # the pool keeps connections live: a subsequent op still hits + serves
    _, _, h = fetch(ng.port, f"/l2ka/ka-{stamp}-0")   # now an L1 HIT
    assert h.get("x-cache") == "HIT", "keepalive location broke the hot path"


def test_l2_keepalive_db_isolation(ng: Nginx, origin: Origin,
                                   redis: RedisServer) -> None:
    """Pooled Redis connections must not cross SELECT state. Alternate two
    locations sharing one address/pool but selecting DB 0 and DB 1; every key
    must land only in its configured database."""
    stamp = time.time_ns()

    for i in range(8):
        k0 = f"ka-db0-{stamp}-{i}"
        k1 = f"ka-db1-{stamp}-{i}"
        key0 = l2_key(k0, prefix="kais:")
        key1 = l2_key(k1, prefix="kais:")
        redis.cli("-n", "0", "DEL", key0, key1)
        redis.cli("-n", "1", "DEL", key0, key1)

        fetch(ng.port, f"/l2ka0/x?k={k0}")
        assert wait_for(
            # noqa: B023 -- late binding is safe here: wait_for consumes the
            # lambda before this iteration ends, so key0 cannot have been
            # rebound. Do not "fix" with a default arg; it would hide a real
            # deferred-closure bug if one is ever introduced below.
            lambda: redis.cli("-n", "0", "EXISTS", key0) == "1",  # noqa: B023
            timeout=4.0), f"DB 0 keepalive write missing for {k0}"
        assert redis.cli("-n", "1", "EXISTS", key0) == "0", \
            f"DB 0 key leaked into DB 1 through keepalive reuse: {k0}"

        fetch(ng.port, f"/l2ka1/x?k={k1}")
        assert wait_for(
            # noqa: B023 -- same as the DB 0 case above: consumed within the
            # iteration, so the late binding cannot observe a rebound key1.
            lambda: redis.cli("-n", "1", "EXISTS", key1) == "1",  # noqa: B023
            timeout=4.0), f"DB 1 keepalive write missing for {k1}"
        assert redis.cli("-n", "0", "EXISTS", key1) == "0", \
            f"DB 1 key leaked into DB 0 through keepalive reuse: {k1}"


def test_l2_cross_instance_fill(ng: Nginx, origin: Origin,
                                redis: RedisServer) -> None:
    """P2: an L1 miss fills from L2. A second, independent nginx with a cold L1
    but the same Redis serves the object another node cached, without hitting
    the origin again."""
    uri = "/l2/p2"
    redis.cli("DEL", l2_key(uri))

    # Instance A (the main server): cold -> origin -> writes L1 + L2
    s, body_a, ha = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in ha, "A should miss to origin first"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "A never wrote the object to L2"
    drain_origin(origin)           # absorb any stray async bg before counting
    origin_after_a = origin.hits

    # Instance B: separate nginx, cold L1, same Redis + same origin
    b = Nginx(ng.binary, ng.module, ng.root.parent / "server-b",
              ng.port + PORT_OFFSETS["l2_cross_instance_fill_b"],
              ng.origin_port, ng.runner_raw,
              ng.single_process, ng.redis_port)
    b.write_config()
    b.config_test()
    b.start()
    try:
        s2, body_b, hb = fetch(b.port, uri)
        assert s2 == 200, f"B status {s2}"
        assert body_b == body_a, f"B body {body_b!r} != A body {body_a!r}"
        assert hb.get("x-cache") == "HIT", \
            f"B X-Cache={hb.get('x-cache')} (expected an L2-fill HIT)"
        if origin.hits != origin_after_a:
            # This failure-only diagnostic reads Origin's documented ring buffer.
            recent = [(round(t, 2), p) for t, p in origin._paths[-15:]]  # pylint: disable=protected-access
            raise AssertionError(
                f"origin was hit on the L2 fill ({origin.hits} vs "
                f"{origin_after_a}); recent origin paths: {recent}")

        # B now has it in L1 too: second read is a plain L1 HIT
        _, body_b2, hb2 = fetch(b.port, uri)
        assert hb2.get("x-cache") == "HIT" and body_b2 == body_a
        assert origin.hits == origin_after_a, "origin hit on B's L1 hit"

        time.sleep(0.2)
        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()




def test_l2_dsn_auth_db(ng: Nginx, origin: Origin,
                        redis_auth: RedisServer) -> None:
    """v5 DSN: redis://:pass@host/2 drives an AUTH + SELECT preamble, then the
    write-through SET lands in the AUTHED instance's db 2."""
    fetch(ng.port, "/l2auth/k1")                   # miss -> store via preamble
    key = l2_key("/l2auth/k1")
    assert wait_for(lambda: redis_auth.cli("-n", "2", "EXISTS", key) == "1",
                    timeout=4.0), \
        "object not in authed redis db 2 (AUTH/SELECT preamble failed?)"
    _, _, h = fetch(ng.port, "/l2auth/k1")
    assert h.get("x-cache") == "HIT", "second read should be an L1 hit"


def test_l2_keepalive_no_auth_replay(ng: Nginx, origin: Origin,
                                     redis_auth: RedisServer) -> None:
    """Deferred enhancement: prove a pooled Redis connection does NOT replay the
    AUTH/SELECT preamble on reuse (ngx_http_cache_turbo_redis.c: op->reused skips
    ngx_http_cache_turbo_redis_preamble() entirely — see redis_launch()). A
    state-inspection assertion (EXISTS/PTTL) cannot show this: the object lands
    in the right db either way, whether or not the preamble ran on every op. Only
    a wire-level trace (Redis MONITOR) tells the difference between "no replay"
    and "replayed harmlessly by hitting the same already-authed session".

    /l2authka/ pairs the v5 AUTH+SELECT DSN with a keepalive pool. A burst of
    DISTINCT-URI misses each open one L2 GET + one L2 SET; with keepalive the
    same handful of pooled connections serve the whole burst, so the preamble
    runs once per connection ACTUALLY OPENED, never once per op.

    NOTE on what is (and is not) asserted. As of the per-fingerprint pool (v16)
    this location gets its OWN keepalive bucket, sized from its OWN keepalive=4,
    independent of any other location's cap and of test execution order (each
    distinct connection profile is bucketed separately -- ka_bucket() in
    ngx_http_cache_turbo_redis.c). So the configured cap IS now honoured. We
    still assert the ORDER-INDEPENDENT property rather than a magic number,
    because it is the stronger claim and is robust to worker count: the preamble
    count does not SCALE with the op count. A pool of any size >= 1 that skips
    the preamble on reuse yields auths << n; a preamble replayed on every op
    yields auths == n exactly. That gap is the property under test, and
    `auths < n` discriminates it soundly for any cap the bucket holds."""
    stamp = time.time_ns()
    n = 20

    with redis_auth.start_monitor() as mon:
        mon.checkpoint()          # drop the monitor connection's own AUTH
        for i in range(n):
            fetch(ng.port, f"/l2authka/auth-{stamp}-{i}")
        time.sleep(0.6)           # let fire-and-forget L2 SETs land
        cmds = mon.commands_seen()

    auths = cmds.count("AUTH")
    selects = cmds.count("SELECT")
    gets = cmds.count("GET")
    sets = cmds.count("SET")

    ops = gets + sets
    assert ops >= n, \
        f"burst did not reach redis as expected (GET={gets} SET={sets}, n={n})"

    # The preamble must have run at least once: a pooled conn is only exempt
    # because SOME earlier op authenticated it. Zero AUTH would mean the monitor
    # never saw the traffic (a broken harness), not a passing module.
    assert auths > 0 and selects > 0, \
        f"no preamble seen at all (AUTH={auths} SELECT={selects}) -- the " \
        f"monitor likely missed the burst; the test proves nothing"

    # THE property: the preamble is not replayed per-op. Replay-on-every-op is
    # AUTH == SELECT == ops (one preamble per GET and per SET). Skip-on-reuse is
    # one per connection opened -- a small constant, independent of `ops`. These
    # are far apart for any pool cap >= 1, so `< ops` needs no magic number and
    # holds whatever cap the process-global pool latched (see docstring).
    assert auths < ops, \
        f"AUTH replayed on reuse: {auths} AUTH for {ops} L2 ops -- the " \
        f"preamble count scales with op count, so pooled conns are " \
        f"re-authenticating instead of reusing an authed session"
    assert selects < ops, \
        f"SELECT replayed on reuse: {selects} SELECT for {ops} L2 ops -- the " \
        f"preamble count scales with op count, so pooled conns are " \
        f"re-SELECTing instead of reusing an already-SELECTed session"

    # the pooled channel still serves correctly after the burst
    _, _, h = fetch(ng.port, f"/l2authka/auth-{stamp}-0")
    assert h.get("x-cache") == "HIT", "keepalive+auth location broke the hot path"


def test_l2_db_select(ng: Nginx, origin: Origin,
                      redis: RedisServer) -> None:
    """SELECT-only preamble (db=1, no auth): the object lands in db 1, not 0."""
    fetch(ng.port, "/l2db/k1")
    key = l2_key("/l2db/k1")
    assert wait_for(lambda: redis.cli("-n", "1", "EXISTS", key) == "1",
                    timeout=4.0), "object not written to db 1 (SELECT preamble?)"
    assert redis.cli("-n", "0", "EXISTS", key) == "0", \
        "object leaked into db 0 — SELECT did not take effect"


def test_l2_tls(ng: Nginx, origin: Origin,
                redis_tls: RedisServer) -> None:
    """rediss:// with server-cert verification against the test CA: the
    write-through SET reaches the TLS redis over an encrypted connection."""
    fetch(ng.port, "/l2tls/k1")
    key = l2_key("/l2tls/k1")
    assert wait_for(lambda: redis_tls.cli("EXISTS", key) == "1", timeout=4.0), \
        "object not in TLS redis (handshake/verify failed?)"
    _, _, h = fetch(ng.port, "/l2tls/k1")
    assert h.get("x-cache") == "HIT", "second read should be an L1 hit"


def test_admin_lock_ttl_oversized_reads_back_clamped(ng: Nginx) -> None:
    """O4.4-b, the read-back half: an oversized cache_turbo_lock_ttl must read
    back off the admin JSON as NGX_HTTP_CACHE_TURBO_TTL_MAX (4294967295).

    This is the assertion the clamp never had. Its sibling in areas/breaker.py,
    test_lock_ttl_oversized_clamped_not_rejected, can only show that an
    oversized value still PARSES -- it is a clamp-not-reject guard, and it says
    so, because before the admin "lock_ttl" field existed there was no path by
    which the clamped VALUE could be observed: lock_ttl_raw is not a variable,
    the setter overwrites its local before storing, and neither returncode nor
    duplicate-rejection distinguishes the custom setter from the
    ngx_conf_set_sec_slot it replaced. Every candidate oracle tried in
    2026-08-23 held pre-fix too, which is why the row stayed open for a month.

    NEGATIVE CONTROL (run 2026-08-23, both directions, recorded in the PR):
    against a binary built from the parent commit -- which emits no "lock_ttl"
    key at all -- _admin_stat's `.get(name, 0)` default returns 0, so the
    equality below fails with `0 != 4294967295`. It is not a presence check
    dressed up as a value check: it fails on the pre-change build for the right
    reason, and only the clamped value satisfies it.

    Two locations, not one, so the field is shown to TRACK config rather than
    be a constant: /_cache_lockttl configures 900000000000s (far above the
    ceiling) and must report the ceiling; /_cache_lockttl_ok configures a
    plain 7s and must report 7. A build that hardcoded TTL_MAX, or that
    reported the ceiling for every location, passes the first arm and fails the
    second.

    Takes only `ng` -- no redis/TLS fixture -- so it cannot early-return into a
    silent skip the way the L2 tests above can."""
    ttl_max = 0xFFFFFFFF

    clamped = _admin_stat(ng, "lock_ttl", "/_cache_lockttl")
    assert clamped == ttl_max, (
        f"cache_turbo_lock_ttl 900000000000s read back as {clamped}, expected "
        f"the NGX_HTTP_CACHE_TURBO_TTL_MAX clamp {ttl_max}. A 0 here means the "
        f"admin JSON carries no \"lock_ttl\" field at all (the pre-clamp-readback "
        f"build); any other non-zero value means the parse-time clamp in "
        f"ngx_http_cache_turbo_lock_ttl_conf() did not apply."
    )

    plain = _admin_stat(ng, "lock_ttl", "/_cache_lockttl_ok")
    assert plain == 7, (
        f"cache_turbo_lock_ttl 7s read back as {plain}, expected 7 -- the admin "
        f"lock_ttl field must report this location's effective value, not a "
        f"constant ceiling."
    )


def _fetch_head_wire(port: int, path: str):
    """Read the complete response, including any forbidden HEAD body bytes."""
    import email.parser
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=HTTP_TIMEOUT) as conn:
        conn.sendall(f"HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii"))
        chunks = []
        while chunk := conn.recv(65536):
            chunks.append(chunk)
    head, separator, body = b"".join(chunks).partition(b"\r\n\r\n")
    assert separator, "incomplete HEAD response headers"
    status_line, _, header_lines = head.partition(b"\r\n")
    status = int(status_line.split()[1])
    headers = email.parser.BytesParser().parsebytes(header_lines + b"\r\n\r\n")
    return status, body, {key.lower(): value for key, value in headers.items()}


def _stop_admin_server(process, sig=None):
    """Stop and reap an isolated server, escalating a timed-out shutdown."""
    import subprocess

    try:
        if sig is None:
            process.terminate()
        else:
            process.send_signal(sig)
    except ProcessLookupError:
        pass
    try:
        return process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        kill_group(process)
        return process.wait()


def test_admin_wire_contract(ng: Nginx) -> None:
    """Freeze both ordered stats representations and safe scrape behavior."""
    import json
    from pathlib import Path

    contract = json.loads((Path(__file__).resolve().parents[2] / "tests" /
                           "stats-contract.json").read_text())
    fetch(ng.port, "/c/c239-contract")
    fetch(ng.port, "/c/c239-contract")
    status, body, headers = fetch(ng.port, "/_cache")
    assert status == 200 and headers["content-type"].startswith("application/json")
    values = json.loads(body)
    registry = contract["vhost_registry"]
    # The registry export is appended after the legacy scalars
    # (docs/admin-stats-contract.md "Registry export").
    assert list(values) == contract["json_keys"] + registry["json_keys"] + ["crawler"], \
        "JSON field order or names changed"
    assert type(values["vhost_registry_drops"]) is int
    assert type(values["vhosts"]) is list
    for slot in values["vhosts"]:
        assert list(slot) == registry["slot_keys"], "vhost slot keys changed"
        assert list(slot["requests"]) == registry["requests"]
        assert list(slot["backend_errors"]) == list(registry["backend_errors"])
    assert list(contract["json_types"]) == contract["json_keys"]
    for key, expected_type in contract["json_types"].items():
        actual_type = str if expected_type == "string" else int
        assert type(values[key]) is actual_type, f"JSON type changed for {key}"
    assert body == json.dumps(values, separators=(",", ":")) + "\n", "JSON bytes changed"
    assert values["hits"] > 0 and values["misses"] > 0
    families = contract["prometheus_families"]
    lines: list[str] = []
    for family in families:
        name = family["name"]
        key = name.removeprefix("cache_turbo_").removesuffix("_total")
        if key == "regen_cost_ms":
            key = "cost_ms"
        elif key == "zone_alloc_failures":
            key = "alloc_failures"
        value = values[key]
        if key == "breaker_state":
            value = {"closed": 0, "open": 1, "half-open": 2}[value]
        lines.extend((f"# HELP {name} {family['help']}\n",
                      f"# TYPE {name} {family['type']}\n",
                      f'{name}{{zone="main"}} {value}\n'))
    for family in registry["families"]:
        name = family["name"]
        lines.extend((f"# HELP {name} {family['help']}\n",
                      f"# TYPE {name} {family['type']}\n"))
        if family["labels"] == ["zone"]:
            lines.append(f'{name}{{zone="main"}} {values["vhost_registry_drops"]}\n')
            continue
        for slot in values["vhosts"]:
            vhost = (slot["vhost"].replace("\\", "\\\\").replace('"', '\\"')
                     .replace("\n", "\\n"))
            tags = f'zone="main",vhost="{vhost}"'
            if family["labels"][-1] == "result":
                lines.extend(f'{name}{{{tags},result="{result}"}} {value}\n'
                             for result, value in slot["requests"].items())
                continue
            if family["labels"] == ["zone", "vhost"]:
                lines.append(f'{name}{{{tags}}} {slot["key_nodes_created"]}\n')
                continue
            for backend, reasons in slot["backend_errors"].items():
                lines.extend(
                    f'{name}{{{tags},backend="{backend}",reason="{reason}"}} {value}\n'
                    for reason, value in reasons.items())
    assert values["crawler"] == crawler_values(contract), "no configured crawler must be zero"
    lines.extend(crawler_exposition(contract, values["crawler"]))
    expected = "".join(lines)
    status, actual, headers = fetch(ng.port, "/_cache?format=prometheus")
    assert status == 200 and headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert actual == expected, "Prometheus bytes or snapshot values changed"
    for suffix, content_type in (("", "application/json"),
                                 ("?format=prometheus", "text/plain")):
        status, head, headers = _fetch_head_wire(ng.port, "/_cache" + suffix)
        assert status == 200 and head == b"" and headers["content-type"].startswith(content_type)
    for suffix in ("", "?autotune=1", "?format=prometheus&autotune=1"):
        status, repeated, _ = fetch(ng.port, "/_cache" + suffix)
        assert status == 200
        assert repeated == (expected if "prometheus" in suffix else body), \
            f"safe scrape changed state: {suffix}"


def test_admin_expired_breaker_scrape(ng: Nginx, origin: Origin) -> None:
    """An expired OPEN breaker stays OPEN until a cache request probes it."""
    import json

    status, _, _ = fetch(ng.port, "/o45/c239-expired")
    assert status == 200
    time.sleep(1.3)
    origin.fail = True
    try:
        status, _, _ = fetch(ng.port, "/o45/c239-expired")
        assert status != 200, "failure did not trip the breaker"
        status, before, _ = fetch(ng.port, "/_cache_o45")
        assert status == 200 and json.loads(before)["breaker_state"] == "open"
        time.sleep(2.3)
        for method, suffix in (("GET", ""), ("GET", "?autotune=1"),
                               ("HEAD", "?format=prometheus"),
                               ("GET", "?format=prometheus&autotune=1"),
                               ("GET", "")):
            status, body, _ = (_fetch_head_wire(ng.port, "/_cache_o45" + suffix)
                               if method == "HEAD" else fetch(ng.port, "/_cache_o45" + suffix))
            assert status == 200
            if method == "HEAD":
                assert body == b""
            elif "prometheus" in suffix:
                assert 'cache_turbo_breaker_state{zone="o45z"} 1\n' in body
            else:
                assert body == before, "expired OPEN scrape changed shared state"
        hits_before_probe = origin.hits_for("c239-expired")
        status, _, _ = fetch(ng.port, "/o45/c239-expired")
        assert status != 200, "expired breaker probe did not reach failing origin"
        assert origin.hits_for("c239-expired") == hits_before_probe + 1, \
            "expired breaker probe did not reach origin"
    finally:
        origin.fail = False
        drain_origin(origin)


def _assert_admin_stats_framing(body: str, zone: str) -> None:
    """Require each frozen family once, in order, with one escaped zone sample.

    The vhost registry families follow the legacy ones. Admin-only locations
    register no identity, so per-vhost families carry no samples here.
    """
    import json
    import re
    from pathlib import Path

    contract = json.loads((Path(__file__).resolve().parents[2] / "tests" /
                           "stats-contract.json").read_text())
    families = contract["prometheus_families"] + contract["vhost_registry"]["families"]
    zone_only = [family.get("labels", ["zone"]) == ["zone"] for family in families]
    lines = body.splitlines(keepends=True)
    zone_lines = 2 * len(families) + sum(zone_only)
    crawler = "".join(crawler_exposition(contract, crawler_values(contract)))
    assert "".join(lines[zone_lines:]) == crawler, "crawler exposition framing changed"
    escaped = zone.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    cursor = 0
    for family, sampled in zip(families, zone_only, strict=True):
        name = family["name"]
        help_line, type_line = lines[cursor:cursor + 2]
        cursor += 2
        assert help_line == f"# HELP {name} {family['help']}\n", "HELP framing changed"
        assert type_line == f"# TYPE {name} {family['type']}\n", "TYPE framing changed"
        if not sampled:
            continue
        prefix = f'{name}{{zone="{escaped}"}} '
        assert re.fullmatch(re.escape(prefix) + r"[0-9]+\n", lines[cursor]), \
            "sample name, escaped label or framing changed"
        cursor += 1


def test_admin_raw_zone_labels(ng: Nginx) -> None:
    """Ordinary label bytes stay stable; configuration metacharacters escape."""
    import pathlib
    import subprocess
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    cases = (("", None), ("normal", "normal"), ("a-b.c_1", "a-b.c_1"),
             ('a\\"b', 'a"b'), (r"a\\b", "a\\b"), (r"a\nb", "a\nb"))
    for token, name in cases:
        with tempfile.TemporaryDirectory(prefix="c239-zone-") as directory:
            root = pathlib.Path(directory)
            (root / "logs").mkdir()
            config = root / "nginx.conf"
            port = ng.port + PORT_OFFSETS["admin_zone_names"]
            config.write_text(
                f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
                f'events {{}}\nhttp {{ cache_turbo_zone "name={token}" 1m; '
                f'server {{ listen 127.0.0.1:{port}; location /stats '
                f'{{ cache_turbo_admin "{token}"; }} }} }}\n')
            command = ng.runner + [str(ng.binary), "-p", directory, "-c", str(config)]
            checked = subprocess.run(command + ["-t"], capture_output=True, text=True,
                                     check=False, env=config_check_env())
            if name is None:
                assert checked.returncode != 0, "empty zone name accepted"
                continue
            assert checked.returncode == 0, (token, checked.stderr)
            process = spawn_group(command, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        status, body, _ = fetch(port, "/stats?format=prometheus")
                        break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError(f"nginx did not start for {token!r}")
                assert status == 200
                escaped = name.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
                assert f'cache_turbo_hits_total{{zone="{escaped}"}} 0\n' in body
                _assert_admin_stats_framing(body, name)
            finally:
                import sys

                failed = sys.exc_info()[0] is not None
                returncode = _stop_admin_server(process)
                if not failed:
                    assert returncode == 0, f"zone {token!r} server exit {returncode}"


def test_admin_stats_reload_restart(ng: Nginx) -> None:
    """A reused zone survives reload; a new master starts with fresh stats."""
    import json
    import pathlib
    import signal
    import subprocess
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    with tempfile.TemporaryDirectory(prefix="c239-reload-") as directory:
        root = pathlib.Path(directory)
        (root / "logs").mkdir()
        config = root / "nginx.conf"
        port = ng.port + PORT_OFFSETS["admin_reload"]
        config.write_text(
            f"{load}pid {root}/nginx.pid;\ndaemon off;\n"
            "events {}\nhttp { cache_turbo_zone name=contract 1m; "
            f"server {{ listen 127.0.0.1:{port}; location /stats "
            "{ cache_turbo_admin contract; } location /c/ { "
            "cache_turbo contract; cache_turbo_key $uri; cache_turbo_valid 60s; "
            f"proxy_pass http://127.0.0.1:{ng.origin_port}/; }} }} }}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c", str(config)]

        def start():
            process = spawn_group(command, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        if fetch(port, "/stats")[0] == 200:
                            return process
                    except OSError:
                        time.sleep(0.05)
                raise AssertionError("isolated nginx did not start")
            except BaseException:
                _stop_admin_server(process)
                raise

        def stats():
            status, body, _ = fetch(port, "/stats")
            assert status == 200
            return json.loads(body)

        process = start()
        try:
            assert fetch(port, "/c/c239-reload")[0] == 200
            assert fetch(port, "/c/c239-reload")[0] == 200
            before = stats()
            assert before["hits"] > 0 and before["misses"] > 0
            children = pathlib.Path(f"/proc/{process.pid}/task/{process.pid}/children")
            old_workers = set(children.read_text(encoding="ascii").split())
            assert old_workers
            process.send_signal(signal.SIGHUP)
            for _ in range(100):
                workers = set(children.read_text(encoding="ascii").split())
                if workers and workers.isdisjoint(old_workers):
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("reload did not replace workers")
            after = stats()
            assert after["hits"] == before["hits"] and after["misses"] == before["misses"]
            returncode = _stop_admin_server(process)
            assert returncode == 0, f"reloaded server exit {returncode}"
            process = start()
            fresh = stats()
            assert fresh["hits"] == 0 and fresh["misses"] == 0
        finally:
            import sys

            failed = sys.exc_info()[0] is not None
            returncode = _stop_admin_server(process)
            if not failed:
                assert returncode == 0, f"restarted server exit {returncode}"

def test_admin_stats_capacity(ng: Nginx) -> None:
    """Real slab capacity stays bounded through eviction, exhaustion and reload."""
    import json
    import pathlib
    import signal
    import subprocess
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    with tempfile.TemporaryDirectory(prefix="stats-capacity-") as directory:
        root = pathlib.Path(directory)
        # mkdtemp is 0700: a root-started nginx drops its workers' privileges
        # and they must still traverse to the static files below.
        root.chmod(0o755)
        (root / "logs").mkdir()
        (root / "body").write_bytes(b"c" * 65536)
        (root / "big").write_bytes(b"x" * (2 * 1024 * 1024))
        config = root / "nginx.conf"
        port = ng.port + PORT_OFFSETS["admin_capacity"]
        origin_port = ng.port + PORT_OFFSETS["admin_capacity_origin"]
        config.write_text(
            f"{load}pid {root}/nginx.pid; daemon off; worker_processes 2;\n"
            f"error_log {root}/error.log notice;\nevents {{}}\nhttp {{ "
            f"access_log off; cache_turbo_zone name=capacity 1m; "
            f"server {{ listen 127.0.0.1:{origin_port}; root {root}; "
            "location / { try_files /body =404; } location = /big {} } "
            f"server {{ listen 127.0.0.1:{port}; location /stats "
            "{ cache_turbo_admin capacity; } location /c/ { "
            "cache_turbo capacity; cache_turbo_key $request_uri; "
            "cache_turbo_valid 1h; cache_turbo_max_size 4m; "
            f"proxy_pass http://127.0.0.1:{origin_port}/; }} }} }}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c", str(config)]
        with (root / "stderr.log").open("w") as stderr:
            process = spawn_group(command, stdout=subprocess.DEVNULL, stderr=stderr)

        def stats():
            status, body, _ = fetch(port, "/stats")
            assert status == 200
            values = json.loads(body)
            assert values["zone_size_bytes"] == 1024 * 1024
            assert 0 <= values["used_bytes"] <= values["zone_reserved_bytes"] \
                <= values["zone_size_bytes"], f"invalid allocator sample: {values}"
            assert type(values["entries"]) is int and 0 <= values["entries"] <= values["used_bytes"]
            assert type(values["alloc_failures"]) is int and values["alloc_failures"] >= 0
            return values

        try:
            for _ in range(100):
                try:
                    empty = stats()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError("isolated capacity server did not start")
            assert empty["used_bytes"] == 0 and empty["zone_reserved_bytes"] > 0
            assert empty["entries"] == 0 and empty["alloc_failures"] == 0
            status, body, _ = fetch(port, "/c/first")
            assert status == 200 and len(body) == 65536
            populated = stats()
            assert populated["used_bytes"] > 0
            assert populated["entries"] == 1
            assert populated["alloc_failures"] == empty["alloc_failures"]
            assert populated["zone_reserved_bytes"] > empty["zone_reserved_bytes"]
            # A distinct-key working set exceeds the entire zone, forcing eviction.
            for index in range(24):
                assert fetch(port, f"/c/key-{index}")[0] == 200
                assert stats()["alloc_failures"] == empty["alloc_failures"]
            evicted = stats()
            assert evicted["evictions"] > populated["evictions"]
            assert evicted["alloc_failures"] == empty["alloc_failures"]
            # The object fits max_size but cannot fit the zone even after eviction.
            status, body, _ = fetch(port, "/c/big")
            assert status == 200 and len(body) == 2 * 1024 * 1024
            # Wait for both original allocator observations to become visible.
            # A response can arrive before the other worker's stats scrape sees
            # the terminal store state; polling here sends no cache traffic.
            for _ in range(100):
                exhausted = stats()
                if (exhausted["evictions"] > evicted["evictions"]
                        and exhausted["used_bytes"] < evicted["used_bytes"]
                        and exhausted["alloc_failures"] == evicted["alloc_failures"] + 1):
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("capacity exhaustion did not evict and release bytes")
            assert exhausted["evictions"] > evicted["evictions"]
            assert exhausted["used_bytes"] < evicted["used_bytes"]
            assert exhausted["alloc_failures"] == evicted["alloc_failures"] + 1
            # Refill before reload; a new cycle must retain the same slab mapping.
            assert fetch(port, "/c/reload")[0] == 200
            # A delivered MISS body can precede its L1 store; a counted cold
            # stub is not completion. This fixture has no L2 or origin X-Cache:
            # an exact-body HIT proves the stored L1 blob is readable.
            deadline = time.monotonic() + 5
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError("capacity refill did not complete L1 storage before reload")
                status, body, headers = fetch(port, "/c/reload", timeout=remaining)
                assert status == 200 and body == "c" * 65536, "invalid capacity refill response"
                if headers.get("x-cache") == "HIT":
                    break
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
            before = stats()
            assert before["alloc_failures"] == exhausted["alloc_failures"]
            children = pathlib.Path(f"/proc/{process.pid}/task/{process.pid}/children")
            old_workers = set(children.read_text(encoding="ascii").split())
            assert old_workers
            process.send_signal(signal.SIGHUP)
            for _ in range(100):
                workers = set(children.read_text(encoding="ascii").split())
                if workers and workers.isdisjoint(old_workers):
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("capacity reload did not replace workers")
            after = stats()
            for key in ("used_bytes", "zone_reserved_bytes", "zone_size_bytes", "entries",
                        "alloc_failures"):
                assert after[key] == before[key], f"reload changed {key}"
            status, exposition, _ = fetch(port, "/stats?format=prometheus")
            assert status == 200
            for key in ("used_bytes", "zone_reserved_bytes", "zone_size_bytes", "entries"):
                assert f'cache_turbo_{key}{{zone="capacity"}} {after[key]}\n' in exposition
            assert (f'cache_turbo_zone_alloc_failures_total{{zone="capacity"}} '
                    f'{after["alloc_failures"]}\n') in exposition
            # Reading either representation, including HEAD, must not count failures.
            assert fetch(port, "/stats", method="HEAD")[0] == 200
            assert stats()["alloc_failures"] == after["alloc_failures"]
            print("capacity live: empty/populated/evicted/exhausted/reload passed")
        finally:
            import sys

            failed = sys.exc_info()[0] is not None
            returncode = _stop_admin_server(process, signal.SIGQUIT)
            if not failed:
                log = (root / "error.log").read_text() + (root / "stderr.log").read_text()
                assert returncode == 0, f"capacity server exit {returncode}: {log}"
                assert "AddressSanitizer" not in log and "runtime error:" not in log, log
                assert "used_bytes underflow" not in log, log
                assert "entries underflow" not in log, log
