"""cache-turbo runtime tests — l2 area.

Split out of ci/tools/test_runtime.py (MAINT-T1). Tests live here; the fixtures,
Origin/Nginx harness and helpers stay in test_runtime_base. test_runtime
star-imports this module, so every test stays reachable as
``test_runtime.<name>`` (run_named.py) and as a bare name inside run_all()
(lint-orphan-tests.py).
"""

from __future__ import annotations

import collections
import concurrent.futures
import contextlib
import dataclasses
import http.server
import json
import os
import re
import socket
import subprocess
from collections.abc import Callable, Iterator

from abort_fixture import (
    COLD_WAIT_POLL,
    AbortRig,
    AbortSite,
    ColdWaitAnchor,
    DelayProxy,
    FileAnchor,
    H2Client,
    Http1Client,
    ProxyAnchor,
    WalkAnchor,
    assert_abort_clean,
    binary_has_debug_log,
    memcached_hit_reply,
    own_timeout_ms,
    redis_hit_reply,
    run_abort_arm,
    run_abort_test,
    run_clean_test,
    run_parks_test,
    run_reentry_test,
    run_shutdown_test,
    run_walk_timeout_test,
    walk_timeout_ms,
)
from nginx_config import REDIS_ACL_FIXTURE_USER, redis_acl_template

# Underscore-prefixed names are NOT re-exported by `import *`, so the
# private helpers this module actually calls are imported explicitly.
from test_runtime_base import *
from test_runtime_base import (
    PORT_OFFSETS,
    MemcachedServer,
    Nginx,
    Origin,
    _admin_lock_waits,
    _admin_stat,
    _backoff_skips,
    _bump_conn,
    _config_test_result,
    _errlog_window_start,
    _fetch_keepalive,
    _redis_conns_received,
    fetch,
    fetch_raw,
    l2_key,
    wait_for,
)

from areas.core import _fault_alloc_config, _FaultAlloc, _no_origin_delay


def test_redis_param_reject_keeps_own_diagnostic(ng: Nginx) -> None:
    """MAINT-C1b regression: a REJECTED redis parameter must keep its own
    config-time diagnostic.

    cache_turbo_redis's trailing-parameter chain is split across several
    handlers that pass an unmatched name down the chain via a NOMATCH
    sentinel. If that sentinel aliases NGX_CONF_ERROR -- which nginx defines
    as (void *) -1, so a `(char *) -1` sentinel DOES alias it -- then a
    handler that owned the parameter and rejected its VALUE is misread by the
    dispatcher as "I did not match this name". The parameter then falls
    through to the last handler in the chain, whose else-branch replaces the
    specific message with the generic "invalid parameter".

    ⚠ The oracle is the ABSENCE of the generic message, not the presence of
    the specific one. Measured against a deliberately-broken build: the owning
    handler logs its diagnostic and THEN returns, so the specific message is
    still emitted; the sentinel collision merely appends a second, bogus
    "invalid parameter" line before the config test fails. A returncode check
    passes on both builds, and so does a substring check for the specific
    message -- which is exactly why the pre-existing
    test_redis_timeout_zero_rejected stayed green through this regression.
    """
    if ng.redis_port is None:
        return

    for bad, want in (
        ("timeout=0", "timeout must be > 0"),
        ("db=-1", "bad db"),
        ("keepalive=-1", "bad keepalive"),
    ):
        def mutate(cfg: str, bad: str = bad) -> str:
            marker = "cache_turbo_redis 127.0.0.1:"
            i = cfg.index(marker)
            end = cfg.index(";", i)
            return cfg[:end] + " " + bad + cfg[end:]

        r = _config_test_result(ng, mutate)
        assert r.returncode != 0, \
            f"cache_turbo_redis {bad} was ACCEPTED by nginx -t:\n{r.stdout}"
        assert want in r.stdout, (
            f"cache_turbo_redis {bad}: the owning handler's diagnostic "
            f"({want!r}) is missing entirely:\n{r.stdout}")
        assert "invalid parameter" not in r.stdout, (
            f"cache_turbo_redis {bad}: a rejected value ALSO produced the "
            f"generic \"invalid parameter\" error -- the handler's "
            f"NGX_CONF_ERROR was misread as the NOMATCH sentinel and fell "
            f"through the rest of the parameter chain:\n{r.stdout}")


def test_redis_tls_untrusted_ca_rejected(
        ng: Nginx, origin: Origin,
        redis_tls_untrusted: RedisServer) -> None:
    """AUD-TLS1: /l2tlsuntrusted/ trusts the SAME CA as /l2tls/, but this
    backend's cert is signed by a DIFFERENT CA. A working
    SSL_CTX_set_verify(PEER) must fail the handshake's chain check, so the
    fire-and-forget L2 write-through must NEVER land -- the key must stay
    absent no matter how long we wait. Before the fix, verify mode stays
    SSL_VERIFY_NONE (the ngx_ssl_trusted_certificate call only loads a store,
    it never flips the mode), the handshake succeeds anyway, and the key
    shows up -- so this assertion is exactly what should currently FAIL."""
    fetch(ng.port, "/l2tlsuntrusted/k1")
    key = l2_key("/l2tlsuntrusted/k1")
    assert not wait_for(
        lambda: redis_tls_untrusted.cli("EXISTS", key) == "1", timeout=2.0), \
        "L2 write-through reached a Redis whose cert chains to an UNTRUSTED " \
        "CA -- SSL_CTX_set_verify(PEER) is not being applied (AUD-TLS1)"


def test_redis_tls_handshake_failure_arms_backoff(
        ng: Nginx, origin: Origin,
        redis_tls_untrusted: RedisServer) -> None:
    """S231-L2-BACKOFF TLS follow-up: a TERMINAL TLS handshake failure
    (bad cert chain here; the same code path also covers wrong SNI, protocol
    mismatch, or the peer closing mid-handshake) must arm the SAME
    per-worker connect backoff a plain TCP connect() refusal arms. Before
    the fix, ngx_http_cache_turbo_redis_tls_handshake_done()'s three failure
    branches (not c->ssl->handshaked, verify-result != X509_V_OK, SNI/host
    mismatch) called op_fail() without op->clcf carrying the backoff
    context far enough for the arm to survive to op_fail() -- so every
    request kept re-dialing and re-handshaking a doomed TLS peer forever
    instead of failing fast after the first failure.

    /l2tlsbackoff/ points at redis_tls_untrusted (cert signed by a CA nginx
    does not trust for this location -- see /l2tlsuntrusted/ above), with
    connect_backoff=5000ms. Unlike /l2backoff/'s plain-TCP fixture, this
    location cannot use `cache_turbo_lock off` + a raw connection-count
    oracle to get an exact "one L2 attempt per request" delta: a MISS here
    still fires a fire-and-forget write-through SET as a SECOND, independent
    L2 op alongside the GET (measured -- a single client request produces
    TWO separate "cache_turbo: redis connect" attempts against
    redis_tls_untrusted, one per op), so raw connection counts are not a
    precise 1:1 oracle. Instead this reuses the SAME oracle
    test_redis_connect_backoff_fails_fast() uses for the plain-TCP case:
    the X-Cache-Turbo-Test-L2-Backoff header's redis fail-fast-skip counter,
    bumped exactly once per op that finds the window already armed
    (_launch()'s choke point), regardless of whether that op is the GET or
    the write-through SET -- so it stays exact no matter how many L2 ops one
    client request fans out into.

    All three requests share ONE kept-alive connection so they land on the
    same worker (per-worker backoff table -- see _fetch_keepalive's
    docstring):
      0. baseline read of the SAME global counter off a request that never
         touches this backend at all (see baseline note below).
      1. request 1 ARMS the window (the handshake failure itself) -- it must
         add exactly ZERO to the counter measured from the baseline.
      2. request 2, inside the 5s window, must fail fast: counter increases.
      3. request 3, still inside the window, must fail fast again: counter
         increases again -- proves it is not a one-shot arm.

    BASELINE NOTE: `ngx_http_cache_turbo_redis_test_backoff_skips` (the
    counter behind the X-Cache-Turbo-Test-L2-Backoff header, see its field
    comment in ngx_http_cache_turbo_module.c ~L6940 -- "process-global...
    per-worker") is a single lifetime atomic for the whole worker process,
    not a per-location or per-test value. `test_redis_connect_backoff_fails_fast`
    (this file, ~L8344) runs EARLIER in run_all() against the SAME worker
    (both tests land on worker 0 under the suite's ordinary scheduling) and
    deliberately leaves it at a nonzero value (its own n2/n3 assertions
    require 2 fail-fast skips to have landed). Reading this counter as if it
    started at 0 for THIS test is a baseline artifact of test ordering, not a
    property of the TLS arm path -- CI's own failure shows the counter at 3
    (Runtime + both ASan jobs, at this exact n1==0 assertion) after
    test_redis_connect_backoff_fails_fast's own n2/n3 sequence left it at 2,
    while a fresh-process, single-test run against this same backend
    measures n1==0 every time -- the counter genuinely starts wherever the
    process's history left it, never per-location zero. So the oracle here
    is a DELTA against a baseline captured from a request
    that provably cannot itself move this counter: /c/ is a plain L1-only
    cache_turbo location (no cache_turbo_redis backend at all), so a GET
    there cannot dial redis and cannot bump the fail-fast skip counter --
    its response's copy of the header is a pure read of "whatever this
    worker's counter already was", taken on the SAME kept-alive connection
    (same worker) as the three probes that follow. This preserves the
    original invariant under test (arming is not itself counted as a skip)
    while dropping the false assumption that the counter starts at absolute
    zero."""
    if ng.redis_port is None:
        return

    conn = http.client.HTTPConnection("127.0.0.1", ng.port, timeout=HTTP_TIMEOUT)
    try:
        s0, b0, h0 = _fetch_keepalive(conn, "/c/l2tlsbackoff-baseline")
        assert s0 == 200, f"baseline request did not reach origin: {s0} {b0}"
        n0 = _backoff_skips(h0, "TLS baseline", driver="redis")

        s1, b1, h1 = _fetch_keepalive(conn, "/l2tlsbackoff/probe-one")
        assert s1 == 200, f"request 1 (arms backoff) did not reach origin: {s1} {b1}"
        n1 = _backoff_skips(h1, "TLS request 1", driver="redis")
        assert n1 == n0, (
            f"request 1 is the TLS handshake failure that ARMS the window "
            f"-- it must not itself be counted as a fail-fast skip "
            f"(baseline={n0}, after arming={n1})")

        s2, b2, h2 = _fetch_keepalive(conn, "/l2tlsbackoff/probe-two")
        assert s2 == 200, f"request 2 (fail-fast) did not reach origin: {s2} {b2}"
        n2 = _backoff_skips(h2, "TLS request 2", driver="redis")
        assert n2 > n1, (
            f"request 2 landed inside the window armed by request 1's TLS "
            f"handshake failure, but the redis fail-fast counter did not "
            f"move ({n1} -> {n2}) -- a TLS handshake failure did not arm "
            f"the connect backoff, so this worker re-dialed and "
            f"re-handshaked a peer already known to be rejecting us")

        s3, b3, h3 = _fetch_keepalive(conn, "/l2tlsbackoff/probe-three")
        assert s3 == 200, f"request 3 (fail-fast) did not reach origin: {s3} {b3}"
        n3 = _backoff_skips(h3, "TLS request 3", driver="redis")
        assert n3 > n2, (
            f"request 3, still inside the 5s window, did not fail fast "
            f"again ({n2} -> {n3}) -- the TLS handshake-failure arm looks "
            f"like a one-shot instead of a window")
    finally:
        conn.close()


def test_redis_tls_expired_cert_rejected(
        ng: Nginx, origin: Origin,
        redis_tls_expired: RedisServer) -> None:
    """AUD-TLS1, second mode: /l2tlsexpired/ trusts the correct CA (chain
    trust is fine) but the leaf cert's own validity window is already
    expired. A working verify must still reject it via the standard OpenSSL
    time check. Same vacuous-guard failure mode as the untrusted-CA test."""
    fetch(ng.port, "/l2tlsexpired/k1")
    key = l2_key("/l2tlsexpired/k1")
    assert not wait_for(
        lambda: redis_tls_expired.cli("EXISTS", key) == "1", timeout=2.0), \
        "L2 write-through reached a Redis with an EXPIRED cert -- " \
        "verification is not actually checking anything (AUD-TLS1)"


def test_l2_tls_keepalive_reuse(ng: Nginx, origin: Origin,
                                redis_tls: RedisServer) -> None:
    """v15-2: the keepalive pool reuses TLS Redis connections across L2 ops, so
    a TLS handshake + AUTH/SELECT is paid once per pooled conn, not per op. A
    distinct-URI burst opens one L2 GET + one L2 SET each; under /l2tlska/
    (keepalive=4) Redis accepts far fewer new TLS connections than the same burst
    under /l2tls/ (no keepalive), where every op dials + handshakes a fresh
    socket. A passing TLS HIT after the burst proves the pooled (already-
    handshaked) channel still serves correctly."""
    n = 60
    stamp = time.time()

    def burst(prefix: str) -> int:
        before = _redis_conns_received(redis_tls)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(lambda i: fetch(ng.port, f"{prefix}tka-{stamp}-{i}"),
                        range(n)))
        # let the fire-and-forget SETs complete + pooled conns settle
        time.sleep(0.6)
        return _redis_conns_received(redis_tls) - before

    off = burst("/l2tls/")     # no keepalive: ~2N fresh TLS connections
    on = burst("/l2tlska/")    # keepalive=4: a small bounded number, then reuse

    assert off > n, f"no-keepalive TLS baseline too low ({off}); expected > {n}"
    assert on * 2 < off, \
        f"TLS keepalive did not cut Redis connection churn (on={on}, off={off})"

    # the pool keeps the TLS channel live: a subsequent op still hits + serves
    _, _, h = fetch(ng.port, f"/l2tlska/tka-{stamp}-0")   # now an L1 HIT
    assert h.get("x-cache") == "HIT", "TLS keepalive location broke the hot path"


def test_l2_keepalive_per_profile_no_starvation(
        ng: Nginx, origin: Origin,
        redis: RedisServer, redis_tls: RedisServer) -> None:
    """v16 per-fingerprint pool: two mutually-unreusable connection profiles
    (plain /l2ka/ and TLS /l2tlska/, distinct sockaddr + tls bit) each keep their
    OWN keepalive bucket and reuse connections, neither starving the other.

    Before v16 the pool was one process-global struct with a single cap latched
    by whichever profile inited first; the loser's conns could saturate that one
    cap and shut the other profile out (documented in lessons.md: /l2tlska/ was
    deterministically starved under single-process ASan, worked around by summing
    both working sets into /l2ka/'s cap). With per-profile buckets that coupling
    is gone: each server sees its own bounded new-connection churn.

    We hammer BOTH profiles concurrently (interleaved so both are hot at once)
    and measure each Redis instance's total_connections_received independently
    (plain and TLS are separate servers on separate ports, so their counters do
    not mix). Each profile opening its working set once and then reusing means
    each counter stays well below the per-op ceiling. A starved profile would
    instead dial a fresh conn per op -> ~2N new connections on that server."""
    n = 40
    stamp = time.time_ns()

    plain_before = _redis_conns_received(redis)
    tls_before = _redis_conns_received(redis_tls)

    def hit(i: int) -> None:
        # interleave the two profiles so both pools are under load simultaneously
        if i % 2 == 0:
            fetch(ng.port, f"/l2ka/pp-{stamp}-{i}")
        else:
            fetch(ng.port, f"/l2tlska/pp-{stamp}-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(hit, range(n)))
    time.sleep(0.6)   # let fire-and-forget L2 SETs + pool settle

    plain_new = _redis_conns_received(redis) - plain_before
    tls_new = _redis_conns_received(redis_tls) - tls_before

    ops_per_profile = n // 2                 # ~20 requests each -> ~2 L2 ops each

    # Each profile reuses: new conns stay a small bounded number (its own cap +
    # slack), far below one-per-op. If either were starved of pool slots it would
    # dial per op and land near ops_per_profile.
    assert 0 < plain_new < ops_per_profile, \
        f"plain profile did not keep its own pool (new conns={plain_new}, " \
        f"ops~={ops_per_profile}) -- starved by the TLS profile?"
    assert 0 < tls_new < ops_per_profile, \
        f"TLS profile did not keep its own pool (new conns={tls_new}, " \
        f"ops~={ops_per_profile}) -- starved by the plain profile?"

    # both channels still serve correctly after the concurrent load
    _, _, hp = fetch(ng.port, f"/l2ka/pp-{stamp}-0")
    assert hp.get("x-cache") == "HIT", "plain keepalive broke after mixed load"
    _, _, ht = fetch(ng.port, f"/l2tlska/pp-{stamp}-1")
    assert ht.get("x-cache") == "HIT", "TLS keepalive broke after mixed load"


def test_l2_purge_key_drops_l2(ng: Nginx, origin: Origin,
                               redis: RedisServer) -> None:
    """P6: a single-key admin purge on an L2-aware endpoint removes the entry
    from BOTH tiers, so it cannot be silently refilled from Redis."""
    uri = "/l2/purgekey"
    redis.cli("DEL", l2_key(uri))

    s, body_a, h = fetch(ng.port, uri)             # miss -> origin -> L1 + L2
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "write-through never reached L2"
    _, _, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT", "should be an L1 hit before purge"

    # purge via the L2-aware admin endpoint
    s, b, _ = fetch(ng.port, f"/_cache_l2?key={uri}", method="POST")
    assert s == 200 and json.loads(b)["purged"] == 1, f"purge result: {s} {b}"

    # L2 entry must be gone (DEL fired); fire-and-forget, so allow a beat
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "0"), \
        "admin purge did not DEL the entry from L2 (P6 regression)"

    # next read is a true miss to the origin (a NEW gen), not an L2 refill — and
    # it must NOT stall: purge clears the cross-node single-flight lock too, so the
    # cold-miss winner re-acquires the NX and goes straight to origin. Before the
    # fix a stale lock made it wait the full lock_timeout (~5s) = the V-HANG.
    origin_before = origin.hits
    t0 = time.monotonic()
    s, body_b, h3 = fetch(ng.port, uri)
    elapsed = time.monotonic() - t0
    assert s == 200 and "x-cache" not in h3, \
        f"post-purge read should miss to origin, got {h3.get('x-cache')}"
    # Scaled by ASAN_TIME_SCALE (FLAKE-ASAN-TIMING-BAND): unscaled outside a
    # sanitizer run.
    budget = 2.0 * sanitizer_time_scale()
    assert elapsed < budget, \
        f"post-purge cold miss stalled {elapsed:.1f}s (stale single-flight " \
        f"lock?, budget {budget:.1f}s)"
    assert origin.hits == origin_before + 1, "origin was not consulted after purge"
    assert body_b != body_a, "post-purge body should be a fresh generation"


def test_l2_expired_consults_l2(ng: Nginx, origin: Origin,
                                redis: RedisServer) -> None:
    """P6: once the L1 copy is fully expired (past its stale window), a read
    consults L2 before the origin. Seed L2 with a fresh blob after L1 expires
    and prove the request serves it as a HIT without hitting the origin."""
    uri = "/l2e/expired"
    redis.cli("DEL", l2_key(uri))

    fetch(ng.port, uri)                            # prime: L1 (valid=1s) + L2
    time.sleep(1.3)                                # past stale_until (stale_mult 1 -> 1s)
    # both L1 and L2 are expired now; reseed ONLY L2 with a fresh, valid blob
    seeded = b"l2-seeded\n"
    blob = make_ctb5_blob(seeded, headers={"Content-Type": "text/plain"})
    redis.set_raw(l2_key(uri), blob, 60_000)       # binary-safe raw RESP SET
    assert redis.cli("EXISTS", l2_key(uri)) == "1", "failed to seed L2"

    origin_before = origin.hits
    s, body, h = fetch(ng.port, uri)
    assert s == 200, f"expired+L2 read status {s}"
    assert h.get("x-cache") == "HIT", \
        f"expired L1 should serve from L2 as HIT, got {h.get('x-cache')}"
    assert body == seeded.decode(), f"served body {body!r} != seeded L2 blob"
    assert origin.hits == origin_before, \
        "origin was hit even though L2 held a fresh copy (P6 regression)"


# The BLOBF_AUTH_SHAREABLE bit of the CTB5 flags u16 (internal.h).
BLOBF_AUTH_SHAREABLE = 0x0010


def _heql2_credentialed_leaks(ng: Nginx, uri: str, seeded: bytes) -> list:
    """Send every HEQ_CREDENTIALED shape to `uri` and return the leaks: an
    X-Cache header, a non-200 status (the origin is healthy) or the seeded
    L2 body."""
    out = []
    for label, hdr in HEQ_CREDENTIALED:
        s, b, h = fetch(ng.port, uri, headers=hdr)
        if s != 200 or h.get("x-cache") is not None or b == seeded.decode():
            out.append((label, s, h.get("x-cache"), b == seeded.decode()))
    return out


def test_l2_promote_vetoes_credentialed_requests(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """HG-EQUIV-L2-PROMOTE-AUTH: on an L1 miss with a valid L2 copy, a request
    carrying Authorization or the location's session cookie is never served
    the L2 copy and never promotes it into L1; an anonymous request does
    (control). The seeded blob carries BLOBF_AUTH_SHAREABLE, so the serve
    chokepoint would admit it for an Authorization request: the request-side
    veto (access_eligible's Authorization gate, the cache_turbo_bypass
    predicate) is the only refusal under test."""
    seeded = b"heq-l2-seeded\n"
    blob = make_ctb5_blob(seeded, headers={"Content-Type": "text/plain"},
                          flags=BLOBF_AUTH_SHAREABLE, location="/heql2/")
    cred_uri, anon_uri = "/heql2/heq-cred", "/heql2/heq-anon"
    cred_key, anon_key = l2_key(cred_uri), l2_key(anon_uri)
    redis.cli("DEL", cred_key, anon_key, lock_key(cred_uri), lock_key(anon_uri))
    redis.set_raw(cred_key, blob, 60_000)
    redis.set_raw(anon_key, blob, 60_000)

    origin_before = origin.hits_for("/heq-cred")
    leaks = _heql2_credentialed_leaks(ng, cred_uri, seeded)
    assert not leaks, \
        f"credentialed request served from L2 (label, status, x-cache, seeded): {leaks}"
    assert origin.hits_for("/heq-cred") == origin_before + len(HEQ_CREDENTIALED), \
        "credentialed requests did not all go to the origin"
    assert redis.get_raw(cred_key) == blob, \
        "a credentialed request rewrote the L2 copy"
    # Drop L2: an anonymous read now MISSes to origin only if nothing above
    # promoted the L2 copy into L1.
    redis.cli("DEL", cred_key)
    origin_before = origin.hits_for("/heq-cred")
    s, b, h = fetch(ng.port, cred_uri)
    assert s == 200 and h.get("x-cache") is None and b != seeded.decode(), \
        f"a credentialed request promoted the L2 copy into L1: {s} {h.get('x-cache')}"
    assert origin.hits_for("/heq-cred") == origin_before + 1, \
        "post-DEL anonymous read did not reach the origin"

    # Control: an anonymous read serves the L2 copy and promotes it into L1.
    origin_before = origin.hits_for("/heq-anon")
    s, b, h = fetch(ng.port, anon_uri)
    assert s == 200 and h.get("x-cache") == "HIT" and b == seeded.decode(), \
        f"anonymous L2 read: {s} {h.get('x-cache')} seeded={b == seeded.decode()}"
    redis.cli("DEL", anon_key)
    s, b, h = fetch(ng.port, anon_uri)
    assert s == 200 and h.get("x-cache") == "HIT" and b == seeded.decode(), \
        f"anonymous L2 hit was not promoted into L1: {s} {h.get('x-cache')}"
    assert origin.hits_for("/heq-anon") == origin_before, \
        "anonymous control reached the origin"


def test_l2_preserves_original_freshness(ng: Nginx, origin: Origin,
                                         redis: RedisServer) -> None:
    """An L2 hit restores remaining freshness instead of resetting the location
    TTL. Seed an already-stale object with one second left in its original
    stale window: first read counts as a stale serve, then the origin is used."""
    uri = "/l2e/original-lifetime"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))
    seeded = b"l2-aged\n"
    counters = ("hits", "stale_serves", "l2_hits")
    before = tuple(_admin_stat(ng, name) for name in counters)
    blob = make_ctb5_blob(
        seeded, created=int(time.time()) - 2, fresh_ttl=1, stale_ttl=4)
    redis.set_raw(key, blob, 60_000)

    origin_before = origin.hits
    s, body, h = fetch(ng.port, uri)
    assert s == 200 and body == seeded.decode()
    assert h.get("x-cache") == "STALE", \
        f"aged L2 object was re-promoted as {h.get('x-cache')}, expected STALE"
    assert origin.hits == origin_before, "stale L2 hit unexpectedly used origin"
    deltas = tuple(_admin_stat(ng, name) - start
                   for name, start in zip(counters, before, strict=True))
    assert deltas == (0, 1, 1), f"stale L2 hit changed {counters} by {deltas}"

    time.sleep(2.3)
    origin_before_expired = origin.hits_for("/original-lifetime")
    s, body2, h2 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h2, \
        f"expired L2 object was still served as {h2.get('x-cache')}"
    assert origin.hits_for("/original-lifetime") == origin_before_expired + 1, \
        "expired L2 object did not fall through to origin"
    assert body2 != seeded.decode()


def _wire_response(port: int, path: str) -> tuple[bytes, bytes]:
    """Read one response off the socket with no parsing client in between.
    Returns (raw_head, body).

    Header injection is a WIRE defect and http.client is the wrong instrument
    for it: it normalises the header block, and a value an attacker split into
    two lines comes back through .getheaders() looking exactly like a header the
    module chose to emit. The raw bytes are the only place the difference is
    visible."""
    _bump_conn()
    s = socket.create_connection(("127.0.0.1", port), timeout=HTTP_TIMEOUT)
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  f"Connection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            rest += chunk
        return head, rest
    finally:
        s.close()


def test_l2_forged_blob_cannot_inject_headers(ng: Nginx, origin: Origin,
                                              redis: RedisServer) -> None:
    """AUD-BLOBE2E1: the AUD-HDR1 restore-side header gate is mutation-proven at
    the UNIT layer (ci/fuzz/fuzz_blob.c -DCT_BLOB_FIXTURES drives
    header_admissible()/blob_validate() directly). What that cannot show is the
    WIRING -- that restore_response() consults the gate on the LIVE serve path.

    Seed L2 with a blob carrying all four AUD-HDR1 primitives at once, then read
    it twice: the first read is the L2-fill serve, the second is the L1 HIT
    promoted from it. Both must be clean. Nothing here reimplements the gate;
    the assertions are on the bytes the client actually receives."""
    uri = "/l2e/forged-headers"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    seeded = b"forged-l2-body\n"
    blob = make_ctb5_blob(seeded, headers={
        # benign, and the POSITIVE CONTROL: it must SURVIVE. Without it a gate
        # that dropped every stored header -- or a serve that quietly fell
        # through to the origin -- would satisfy every assertion below.
        "Content-Type":       "text/plain",
        # 1. CR/LF in a value -> response splitting.
        "X-Split":            "ok\r\nInjected: yes",
        # 2. a header NAME that is not a token and carries its own CRLF.
        "X-Bad\r\nEvil:":     "1",
        # 3. Transfer-Encoding -> smuggling against a downstream proxy/CDN.
        "Transfer-Encoding":  "chunked",
        # 4. Set-Cookie -> session fixation from a poisoned cache entry.
        "Set-Cookie":         "sess=attacker",
    })
    redis.set_raw(key, blob, 60_000)
    assert redis.cli("EXISTS", key) == "1", "failed to seed the forged blob"

    origin_before = origin.hits

    def assert_clean(stage: str) -> bytes:
        head, body = _wire_response(ng.port, uri)
        low = head.lower()
        assert b"injected" not in low, \
            f"{stage}: CRLF in a stored header value SPLIT into a new response " \
            f"header -- restore_response() did not consult header_admissible()" \
            f"\n{head!r}"
        assert b"evil" not in low, \
            f"{stage}: a non-token stored header name reached the wire\n{head!r}"
        assert b"\nset-cookie:" not in low, \
            f"{stage}: Set-Cookie survived restore (session fixation); it is on " \
            f"the store-side skip list and restore must mirror it\n{head!r}"
        assert b"\ntransfer-encoding:" not in low, \
            f"{stage}: Transfer-Encoding survived restore (smuggling)\n{head!r}"
        # positive control -- the response really is the restored blob
        assert b"\ncontent-type: text/plain" in low, \
            f"{stage}: benign stored header did NOT survive, so the clean " \
            f"assertions above prove nothing\n{head!r}"
        assert body == seeded, \
            f"{stage}: served body {body!r} is not the seeded blob's body"
        return low

    # 1st read: no L1 entry exists, so this is the L2-fill serve.
    first = assert_clean("L2-fill serve")
    assert b"x-cache: hit" in first, \
        "seeded L2 object was not served from L2 -- this test never reached " \
        "the restore path at all"
    assert origin.hits == origin_before, \
        "origin was consulted, so the response is not the forged blob"

    # 2nd read: served from the L1 copy the fill above promoted. Same
    # restore_response() call site (module.c:6738) -- what this second stage
    # actually pins is that L1 holds the RAW forged blob and is re-filtered on
    # every serve, rather than caching a once-sanitised copy at fill time. A
    # future "filter once on the way in" optimisation would leave the first
    # stage green and break this one.
    # NOT covered here: the SIE-snapshot restore at module.c:7093, which is a
    # genuinely separate call site and still has no e2e forged-blob test.
    second = assert_clean("L1 HIT serve")
    assert b"x-cache: hit" in second, "second read should be an L1 HIT"
    assert origin.hits == origin_before, "L1 HIT unexpectedly used the origin"


# P4-3: the wire value of NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED. Spelled out
# here rather than imported because these tests are a BLACK-BOX consumer of the
# wire format -- a test that read the constant from the same source the module
# reads it from could not notice the two drifting apart.
BLOBF_HDRS_VETTED = 0x0020


def test_l2_store_stamps_hdrs_vetted_bit(ng: Nginx, origin: Origin,
                                         redis: RedisServer) -> None:
    """P4-3, the POSITIVE control for BLOBF_HDRS_VETTED.

    Every other P4-3 test is a safety assertion -- they all pass just as well
    if the bit is never set at all, because the fail-safe direction of this
    change is "no bit => run the full gate => today's behaviour". So without
    this test the entire optimisation could silently never engage and CI would
    stay green forever.

    The store path writes ONE buffer to both L1 and L2 (filters.c hands the
    same `blob` to l1->store() and backend->set()), so the bytes sitting in
    Redis after a MISS are byte-identical to the ones in L1. Reading the flags
    u16 back out of Redis is therefore a direct observation of what the store
    path stamped -- no module introspection needed.

    ⚠ This is also the test that fails if someone later removes the store-time
    stamp as "dead code": it is the only place the bit's presence is asserted
    rather than its absence."""
    uri = "/l2e/vetted-stamp"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    status, _body, hdrs = fetch(ng.port, uri)
    assert status == 200 and "x-cache" not in hdrs, \
        f"first request should MISS to origin, got X-Cache={hdrs.get('x-cache')}"

    # the L2 write-through is fire-and-forget
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "the store path never wrote the object through to L2"

    blob = redis.get_raw(key)
    assert blob is not None and len(blob) >= 44, \
        f"could not read the stored blob back out of L2: {blob!r}"

    flags = struct.unpack_from("<H", blob, 6)[0]
    assert flags & BLOBF_HDRS_VETTED, \
        f"the store path did NOT stamp BLOBF_HDRS_VETTED (flags=0x{flags:04x}). " \
        f"The restore-side fast path can never engage, so P4-3 is a no-op -- " \
        f"and every other P4-3 test still passes, because they only assert " \
        f"the SAFE direction."

    # The bits P3-2/S232 own must be untouched on an ordinary entry: this is a
    # plain cacheable 200, neither breaker-only nor origin-pre-compressed. A
    # stamp that scribbled a wider mask than its own bit would show up here.
    assert not (flags & 0x0001), \
        f"an ordinary entry was stamped BLOBF_BREAKER_ONLY (flags=0x{flags:04x})"
    assert not (flags & 0x000E), \
        f"an ordinary entry was stamped BLOBF_ORIGIN_ENCODED or a non-zero " \
        f"ae-class (flags=0x{flags:04x})"


def test_l2_forged_vetted_bit_does_not_bypass_header_gate(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """P4-3, THE security assertion of BLOBF_HDRS_VETTED.

    The bit means "ngx_http_cache_turbo_header_admissible() has already run
    over every header in this blob, restore may skip it". That is only true of
    a blob this worker serialised. But the store path hands the SAME buffer to
    l1->store() AND to backend->set(), so a stamped blob really does travel out
    to Redis -- and an L2 writer (compromised, other-tenant, or MITM'd:
    AUD-TLS1) can hand one back, or simply set 0x0020 on a blob of their own.
    Honouring it off the wire would turn ONE BIT into a response-splitting,
    smuggling and Set-Cookie primitive.

    So: seed L2 with the SAME four AUD-HDR1 primitives
    test_l2_forged_blob_cannot_inject_headers uses, but with the vetted bit
    FORGED on. The module must clear the bit at L2 ingress (redis.c, on its
    private r->pool copy) and run the full gate regardless. Both stages of the
    read must be as clean as the unforged case.

    ⚠ This is deliberately NOT a variant of the fast path. The fast path going
    wrong costs CPU; this going wrong is a cross-user disclosure. It is also
    NOT redundant with the fixture suite in ci/fuzz: that drives clear_vetted()
    and the gate directly, and cannot show that redis.c actually CALLS the
    demotion on the live fill path. Here the assertions are on the raw wire
    bytes the client receives."""
    uri = "/l2e/forged-vetted"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    seeded = b"forged-vetted-body\n"
    blob = make_ctb5_blob(seeded, headers={
        # positive control -- must SURVIVE, or a gate that dropped everything
        # (or a silent fall-through to origin) would satisfy the rest vacuously.
        "Content-Type":       "text/plain",
        "X-Split":            "ok\r\nInjected: yes",
        "X-Bad\r\nEvil:":     "1",
        "Transfer-Encoding":  "chunked",
        "Set-Cookie":         "sess=attacker",
    }, flags=BLOBF_HDRS_VETTED)

    # Prove the fixture really carries the bit before asserting the module
    # ignores it. Without this, a make_ctb5_blob() that silently dropped the
    # flags argument would leave every assertion below passing for the wrong
    # reason -- it would just be re-running the unforged test.
    assert struct.unpack_from("<H", blob, 6)[0] & BLOBF_HDRS_VETTED, \
        "the seeded blob does not actually carry BLOBF_HDRS_VETTED, so this " \
        "test would prove nothing about the forged-bit path"

    redis.set_raw(key, blob, 60_000)
    assert redis.cli("EXISTS", key) == "1", \
        "failed to seed the forged vetted blob"

    origin_before = origin.hits

    def assert_clean(stage: str) -> bytes:
        head, body = _wire_response(ng.port, uri)
        low = head.lower()
        assert b"injected" not in low, \
            f"{stage}: a forged BLOBF_HDRS_VETTED bit switched off the " \
            f"restore-side header gate -- CRLF in a stored value SPLIT into a " \
            f"new response header. One bit = response splitting.\n{head!r}"
        assert b"evil" not in low, \
            f"{stage}: forged vetted bit let a non-token stored header name " \
            f"reach the wire\n{head!r}"
        assert b"\nset-cookie:" not in low, \
            f"{stage}: forged vetted bit let Set-Cookie survive restore " \
            f"(session fixation)\n{head!r}"
        assert b"\ntransfer-encoding:" not in low, \
            f"{stage}: forged vetted bit let Transfer-Encoding survive " \
            f"restore (request smuggling)\n{head!r}"
        assert b"\ncontent-type: text/plain" in low, \
            f"{stage}: benign stored header did NOT survive, so the clean " \
            f"assertions above prove nothing\n{head!r}"
        assert body == seeded, \
            f"{stage}: served body {body!r} is not the seeded blob's body"
        return low

    # 1st read: the L2-fill serve. This is the stage the ingress demotion in
    # redis.c directly protects.
    first = assert_clean("L2-fill serve with forged vetted bit")
    assert b"x-cache: hit" in first, \
        "seeded L2 object was not served from L2 -- this test never reached " \
        "the restore path at all"
    assert origin.hits == origin_before, \
        "origin was consulted, so the response is not the forged blob"

    # 2nd read: served from the L1 copy the fill promoted. The promotion writes
    # the SAME demoted buffer, so the bit must still be absent -- if the
    # clearing happened anywhere later than ingress (say, only in serve()), the
    # copy that landed in L1 would still carry it and THIS stage would be the
    # one that leaks, on every subsequent hit, for the entry's whole lifetime.
    second = assert_clean("L1 HIT promoted from the forged L2 blob")
    assert b"x-cache: hit" in second, "second read should be an L1 HIT"
    assert origin.hits == origin_before, "L1 HIT unexpectedly used the origin"


def test_l2_restore_href_array_alignment_ubsan(ng: Nginx, origin: Origin,
                                               redis: RedisServer) -> None:
    """S231-HDRWALK-VALIDATE-STRICTER regression: blob_validate()'s
    S231-PERF-HDRWALK refs array (ngx_http_cache_turbo_blob_href_t, which holds
    two `const u_char *` members) was allocated with ngx_pnalloc() -- nginx's
    UNALIGNED byte allocator -- instead of ngx_palloc(). Under UBSan this was
    caught immediately on the very first L2-fill restore carrying a header:

        ngx_http_cache_turbo_module.c:990:26: runtime error: member access
        within misaligned address ... which requires 8 byte alignment

    and the worker exited (code 1) mid-response, which is why
    test_breaker_l2_arming_site_gated_white_box (an unrelated test that merely
    happens to exercise an L2-fill restore) died with a bare
    RemoteDisconnected under the ASan/UBSan job with no other signal. This
    test pins the actual defect directly rather than relying on that
    coincidence: seed a real multi-header L2 blob, restore it (L2-fill serve,
    then the promoted L1 HIT), and require BOTH the response bytes to be
    correct AND the worker to still be alive afterward. A misaligned refs[]
    write/read either crashes the worker outright (caught by assert_clean_logs
    -> nginx exiting non-zero) or, under plain ASan without UBSan, is silently
    tolerated by x86's relaxed alignment -- so the byte-correctness assertions
    below are the fallback oracle for a non-UBSan build, and assert_clean_logs
    at suite teardown is what actually proves the worker survived.
    """
    # Path coverage: restore_response() hands blob_validate() a 24-entry
    # STACK array (stack_refs[24], module.c restore_response()); only a blob
    # with MORE than 24 headers falls back to ngx_palloc(r->pool, ...), which
    # is the allocation this regression is actually about. The original
    # 4-header case alone only ever ran the stack path, so the pool path was
    # never exercised (CT-ALIGN-TEST-POOL-PATH). Run both, plus the exact
    # 24 (last stack size) / 25 (first pool size) boundary pair, each with the
    # same restore + byte-correctness oracle.
    _href_align_roundtrip(ng, origin, redis, "/l2e/href-align", [
        ("X-Align-A", "alpha"),
        ("X-Align-B", "bravo-bravo"),
        ("X-Align-C", "charlie-charlie-charlie"),
    ])                                                  # 4 hdrs: stack path
    _href_align_roundtrip(ng, origin, redis, "/l2e/href-align-24",
                          _align_hdrs(23, 1))           # 24 hdrs: stack, full
    # Pool path (25/48 headers): the refs array lands at the request pool's
    # d.last, i.e. right after the byte-aligned ngx_pnalloc() of the blob copy
    # whose size is the blob length. A fixed blob size therefore pins ONE
    # offset residue (observed: always 0 mod 8), and a regressed ngx_pnalloc()
    # for refs[] would pass by luck. Growing the body 0..7 bytes shifts the
    # blob length through every residue mod 8, so an odd (misaligned) refs
    # offset is hit deterministically (CT-ALIGN-POOL-OFFSET-DETERMINISM).
    for pad in range(8):
        _href_align_roundtrip(ng, origin, redis, f"/l2e/href-align-25-p{pad}",
                              _align_hdrs(24, 2), body_pad=pad)
        _href_align_roundtrip(ng, origin, redis, f"/l2e/href-align-48-p{pad}",
                              _align_hdrs(47, 3), body_pad=pad)
    _href_align_unaligned_request_pool(ng, origin, redis)


def _href_align_unaligned_request_pool(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """CT-ALIGN-POOL-UNALIGNED-CASE: deterministic odd request-pool offset
    for the >24-header refs[] allocation, driven by the URI length rather than
    the blob length.

    A request pool's first block has only ~200-250 bytes free when the
    restore runs, less than the 400-byte refs[] array of a 25-header blob, so
    refs[] never lands at the first block's d.last (a fresh block starts
    aligned). It lands in a LATER block, at that block's d.last, and that
    block's offset is set by whatever byte-allocated (ngx_pnalloc) string
    overflowed into it first. A short URI never overflows, so the 0..7-byte
    body sweep above only works through the L2-fill blob copy. Here the blob is
    fixed and the URI is longer than the first block's free space (400+ bytes),
    so the key string opens the second block and its length residue becomes
    the refs[] offset; growing the URI 0..7 bytes walks every residue mod 8
    (observed offsets 2,3,..,7,0,1 for the first L2 read). A regressed
    ngx_pnalloc() for refs[] then hands back a misaligned pointer and UBSan
    alignment kills the worker on the very first residue != 0."""
    hdrs = _align_hdrs(24, 2)                           # 25 hdrs: pool path
    for extra in range(8):
        _href_align_roundtrip(
            ng, origin, redis,
            "/l2e/href-align-long-uri-" + "u" * (400 + extra), hdrs)

def _align_hdrs(n: int, pad: int) -> list[tuple[str, str]]:
    """n distinct custom headers; `pad` varies the value lengths so the
    pool offset the refs array lands on differs between cases (a misaligned
    ngx_pnalloc() result is only visible when d.last happens to be odd)."""
    return [(f"X-Align-{i:02d}", f"v{i:02d}-" + "x" * ((i * 3 + pad) % 11))
            for i in range(n)]


def _href_align_roundtrip(ng: Nginx, origin: Origin, redis: RedisServer,
                          uri: str,
                          extra: "list[tuple[str, str]]",
                          body_pad: int = 0) -> None:
    """Seed a CTB5 blob carrying Content-Type plus `extra`, restore it via the
    L2-fill serve then the promoted L1 HIT, and require every header and the
    body byte-exact on both reads (worker survival is proven by
    assert_clean_logs at suite teardown)."""
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    # Multiple headers so the refs[] array holds more than one entry -- a
    # single-entry array can land on an accidentally-aligned offset and hide
    # the bug. Values are distinct so a misaligned/garbage read is visible as
    # wrong bytes even if the worker does not outright crash.
    seeded = b"href-align-body\n" + b"p" * body_pad
    headers = {"Content-Type": "text/plain"}
    headers.update(extra)
    blob = make_ctb5_blob(seeded, headers=headers)
    redis.set_raw(key, blob, 60_000)
    assert redis.cli("EXISTS", key) == "1", "failed to seed the alignment blob"

    origin_before = origin.hits
    l2_hits_before = _admin_stat(ng, "l2_hits")

    # 1st read: L2-fill restore (the call site that allocates refs[] via
    # blob_validate(..., r->pool, &refs)); 2nd read: L1 HIT promoted from the
    # fill above -- same restore_response() call site, second walk of the same
    # refs-array allocation path.
    for stage in ("L2-fill serve", "L1 HIT serve"):
        if stage == "L1 HIT serve":
            # The 1st read must have been the L2 fill (exactly one L2 hit),
            # else the "L2-fill" stage never reached the restore path.
            assert _admin_stat(ng, "l2_hits") == l2_hits_before + 1, \
                f"{uri}: 1st read was not exactly one L2 hit"
        st, body, h = fetch(ng.port, uri)
        assert st == 200, f"{uri} {stage}: status {st}"
        assert h.get("x-cache") == "HIT", \
            f"{uri} {stage}: expected HIT from the seeded blob, got " \
            f"x-cache={h.get('x-cache')!r} (status {st})"
        assert body == seeded.decode(), \
            f"{uri} {stage}: body corrupted -- {body!r} != {seeded!r}"
        for name, val in extra:
            assert h.get(name.lower()) == val, \
                f"{uri} {stage}: {name} corrupted: {h.get(name.lower())!r} " \
                f"!= {val!r}"
        assert origin.hits == origin_before, \
            f"{uri} {stage}: origin was consulted; response is not the " \
            "seeded blob"
    # 2nd read must be an L1 serve: l2_hits unchanged since the fill. If both
    # reads were L2 hits the promoted-L1 restore walk would go untested.
    assert _admin_stat(ng, "l2_hits") == l2_hits_before + 1, \
        f"{uri}: 2nd read was an L2 hit, not an L1 serve"


def test_sie_forged_blob_cannot_inject_headers(ng: Nginx, origin: Origin,
                                               redis: RedisServer) -> None:
    """AUD-SIEBLOB1: test_l2_forged_blob_cannot_inject_headers pins the L2-fill
    and L1-HIT serve paths, both of which call
    ngx_http_cache_turbo_restore_response() from module.c:6738. There is a
    SECOND, genuinely separate call site at module.c:7093
    (ngx_http_cache_turbo_sie_rewrite(), the stale-if-error snapshot replay
    that fires when a fully-expired entry's origin revalidation returns a
    5xx) that was never driven with a forged blob -- so the header-admissible
    gate's wiring on THAT path was unproven at runtime.

    Seed L2 directly with a blob that is already past its serveable window
    (rem_stale <= 0) but still inside its stale-if-error window (RFC-2 CTB4
    sie_ttl), carrying the same AUD-HDR1 forged-header primitives as the L2
    test. With no L1 entry present, a read consults L2, finds the object
    EXPIRED, arms ctx->sie_snap from the L2 blob (the L2-arm branch, not the
    L1 one), and falls through to the origin -- which is forced to answer
    5xx, driving ngx_http_cache_turbo_sie_rewrite() -> restore_response()
    over the forged snapshot. Assertions are on the RAW WIRE BYTES, exactly
    like the L2 test."""
    uri = "/l2e/forged-sie-headers"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    seeded = b"forged-sie-body\n"
    now = int(time.time())
    blob = make_ctb5_blob(
        seeded,
        headers={
            # benign positive control -- must SURVIVE, see the L2 test for why.
            "Content-Type":       "text/plain",
            # 1. CR/LF in a value -> response splitting.
            "X-Split":            "ok\r\nInjected: yes",
            # 2. a header NAME that is not a token and carries its own CRLF.
            "X-Bad\r\nEvil:":     "1",
            # 3. Transfer-Encoding -> smuggling against a downstream proxy/CDN.
            "Transfer-Encoding":  "chunked",
            # 4. Set-Cookie -> session fixation from a poisoned cache entry.
            "Set-Cookie":         "sess=attacker",
        },
        # created far enough in the past that the object is already outside
        # its serveable window (rem_stale = stale_ttl - age <= 0)...
        created=now - 100,
        fresh_ttl=1,
        stale_ttl=10,
        # ...but sie_ttl still covers "now": now < created + sie_ttl.
        sie_ttl=300,
    )
    redis.set_raw(key, blob, 60_000)
    assert redis.cli("EXISTS", key) == "1", "failed to seed the forged SIE blob"

    origin_before = origin.hits_for("forged-sie-headers")
    origin.fail = True
    try:
        head, body = _wire_response(ng.port, uri)
        low = head.lower()
        assert b"injected" not in low, \
            f"SIE replay: CRLF in a stored header value SPLIT into a new " \
            f"response header -- ngx_http_cache_turbo_sie_rewrite() did not " \
            f"consult header_admissible() on the SIE snapshot path\n{head!r}"
        assert b"evil" not in low, \
            f"SIE replay: a non-token stored header name reached the wire " \
            f"on the SIE snapshot path\n{head!r}"
        assert b"\nset-cookie:" not in low, \
            f"SIE replay: Set-Cookie survived the SIE snapshot restore " \
            f"(session fixation)\n{head!r}"
        assert b"\ntransfer-encoding:" not in low, \
            f"SIE replay: Transfer-Encoding survived the SIE snapshot " \
            f"restore (smuggling)\n{head!r}"
        # positive control -- a truncated/short read cannot vacuously satisfy
        # the assertions above.
        assert b"\ncontent-type: text/plain" in low, \
            f"SIE replay: benign stored header did NOT survive, so the " \
            f"clean assertions above prove nothing\n{head!r}"
        assert b"x-cache: stale-if-error" in low, \
            "seeded blob was not replayed via the SIE snapshot path -- this " \
            f"test never reached ngx_http_cache_turbo_sie_rewrite() at all\n{head!r}"
        assert body == seeded, \
            f"SIE replay: served body {body!r} is not the seeded blob's body"
        assert origin.hits_for("forged-sie-headers") == origin_before + 1, \
            "the failing-origin revalidation was not actually consulted -- " \
            "this test would pass even without a real SIE rewrite"
    finally:
        origin.fail = False
        drain_origin(origin)


def test_ctb5_date_replayed_from_blob(ng: Nginx, origin: Origin,
                                      redis: RedisServer) -> None:
    """CTB5 / PERF-AUD2-02: the Date header on a hit is the 29 bytes STORED in
    the blob, not a per-hit ngx_http_time() render of `created`.

    The oracle has to distinguish those two, and simply asserting
    Date == render(created) cannot -- the old formatting path produced exactly
    that. So the seeded blob's stored Date field is deliberately set to a
    DIFFERENT (but well-formed) timestamp than its `created` field, and the
    test asserts the served Date is the STORED bytes. Only a restore that
    memcpy's the field can pass; a restore that formats `created` returns the
    other value.

    Age still derives from `created`, so the two fields stay independently
    observable and the assertion cannot be satisfied by accident."""
    uri = "/l2e/ctb5-date"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    created = int(time.time())
    stored_date = b"Wed, 07 Feb 2018 11:22:33 GMT"
    assert len(stored_date) == CTB5_DATE_LEN
    assert stored_date != ctb5_date(created), \
        "fixture is vacuous: the stored Date matches what created would render"

    seeded = b"ctb5-date-body\n"
    redis.set_raw(key, make_ctb5_blob(seeded, created=created,
                                      date_field=stored_date), 60_000)

    origin_before = origin.hits
    s, body, h = fetch(ng.port, uri)
    assert s == 200 and body == seeded.decode(), f"{s} {body!r}"
    assert h.get("x-cache") == "HIT", \
        f"seeded L2 blob should serve as HIT, got {h.get('x-cache')}"
    assert origin.hits == origin_before, "origin consulted despite a fresh L2 copy"
    assert h.get("date") == stored_date.decode(), \
        f"Date {h.get('date')!r} is not the blob's stored field " \
        f"{stored_date.decode()!r} -- restore re-formatted created instead " \
        "of replaying the precomputed field"


def test_ctb5_role_tag_restores_typed_headers(ng: Nginx, origin: Origin,
                                              redis: RedisServer) -> None:
    """CTB5 / PERF-AUD2-03: restore_response_headers() files Content-Type,
    ETag and Last-Modified off the stored role tag instead of re-comparing
    names. All three must still land in exactly the places they landed before:
    Content-Type on the typed field (so it comes back as the response's
    Content-Type, not a duplicate list header), ETag/Last-Modified emitted AND
    captured for the conditional-request comparison.

    The conditional leg is what proves the ETag was captured rather than
    merely echoed: a matching If-None-Match must produce a 304, which only
    happens if the role switch stored *etagp."""
    uri = "/l2e/ctb5-roles"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    seeded = b"ctb5-roles-body\n"
    redis.set_raw(key, make_ctb5_blob(seeded, headers={
        "Content-Type": "application/x-ctb5",
        "ETag": '"ctb5tag"',
        "Last-Modified": "Wed, 07 Feb 2018 11:22:33 GMT",
        "X-Plain": "other-role",
    }), 60_000)

    s, body, h = fetch(ng.port, uri)
    assert s == 200 and body == seeded.decode(), f"{s} {body!r}"
    assert h.get("x-cache") == "HIT", f"expected HIT, got {h.get('x-cache')}"
    assert h.get("content-type") == "application/x-ctb5", \
        f"Content-Type not restored onto the typed field: {h.get('content-type')}"
    assert h.get("etag") == '"ctb5tag"', f"ETag not emitted: {h.get('etag')}"
    assert h.get("last-modified") == "Wed, 07 Feb 2018 11:22:33 GMT", \
        f"Last-Modified not emitted: {h.get('last-modified')}"
    assert h.get("x-plain") == "other-role", \
        f"an HROLE_OTHER header was lost: {h.get('x-plain')}"

    s2, b2, _ = fetch_raw(ng.port, uri,
                          headers={"If-None-Match": '"ctb5tag"'})
    assert s2 == 304 and b2 == "", \
        f"role-tagged ETag was not captured for the conditional: {s2} {b2!r}"


def test_l2_malformed_blob_rejected(ng: Nginx, origin: Origin,
                                    redis: RedisServer) -> None:
    """STAB-4: a malformed L2 blob must be fully validated and REJECTED before it
    is inserted into L1 (the old code stored first and only failed in serve(),
    poisoning the L1 slot). Each bad blob => a clean MISS to origin, a real body,
    and a subsequent request that is a legitimate HIT (no poisoned L1, no crash).
    The origin serves a dynamic gen-<n> body."""
    cases = {
        "wrong-magic":   make_ctb5_blob(b"x", magic=0x43544232,
        location="/l2/"),                    # CTB2
        "wrong-version": make_ctb5_blob(b"x", version=2,
        location="/l2/"),
        # CTB3 (prior wire format): a stale on-disk blob from the pre-RFC-2 build
        # must miss-to-origin once (self-heal), not be parsed at a shifted layout.
        "old-ctb3":      make_ctb5_blob(b"x", magic=0x43544233, version=3,
        location="/l2/"),
        # CTB5 (PERF-AUD2-02/03): the IMMEDIATELY PRIOR format, a 76-byte header
        # without a place.
        "old-ctb5": (
            struct.pack("<IHHIIIIqIII", 0x43544235, 5, 0, 200, 0, 0, 1,
                        int(time.time()), 60, 240, 0)
            + bytes([29]) + ctb5_date(int(time.time())) + b"\x00\x00" + b"x"),
        # CTB4: the L2 ingress case the version bump exists for -- a blob
        # written by a
        # peer node still running the old build lands in a shared Redis and
        # must be rejected as a clean MISS, with no partial parse at the old
        # 44-byte header offsets and no OOB read off the shorter header. Built
        # verbatim at the CTB4 layout (44-byte header, 8-byte-minimum TLV
        # entries with NO role byte), not by asking make_ctb5_blob() to lie
        # about its version, so the bytes really are the old wire format.
        "old-ctb4": (
            struct.pack("<IHHIIIIqIII", 0x43544234, 4, 0, 200, 1,
                        4 + 12 + 4 + 10, 1, int(time.time()), 60, 240, 0)
            + struct.pack("<I", 12) + b"Content-Type"
            + struct.pack("<I", 10) + b"text/plain"
            + b"x"),
    }

    # The two length-overflow cases are built directly on the CTB6 header so
    # the forged length is the ONLY thing wrong with them (a wrong header size
    # would be caught by the magic/version check first and prove nothing).
    def _ctb5_head(nheaders: int, headers_len: int, body_len: int) -> bytes:
        created = int(time.time())
        head = struct.pack("<IHHIIIIqIII", 0x43544236, 6, 0, 200, nheaders,
                           headers_len, body_len, created, 60, 240, 0)
        return (head + bytes([29]) + ctb5_date(created) + loc_place("/l2/")
                + b"\x00\x00")

    cases["hdrlen-overflow"] = _ctb5_head(1, 0xFFFF, 1) + b"\x01"
    cases["bodylen-overflow"] = _ctb5_head(0, 0, 0xFFFF)

    # --- CTB5 (PERF-AUD2-02/03) field-level rejects. -----------------------
    # The stored Date field is chosen by whoever wrote the L2 entry, and
    # restore emits it VERBATIM as a response header value -- the AUD-HDR1
    # response-splitting primitive. It must be validated, never replayed on
    # trust, so each of these must be a clean MISS rather than a served
    # response carrying the forged bytes.
    #
    # A blob one byte short of the fixed header: the validator's very first
    # length check must reject it before ANY field read, or the date/role
    # reads below run off the end of the buffer.
    cases["truncated-header"] = _ctb5_head(0, 0, 0)[:91]
    # date_len != 29. Both directions: a short field would leave the tail of
    # the fixed slot unexamined by the charset scan, a long one cannot fit.
    cases["date-len-short"] = make_ctb5_blob(b"x", date_len=28,
        location="/l2/")
    cases["date-len-long"] = make_ctb5_blob(b"x", date_len=200,
        location="/l2/")
    cases["date-len-zero"] = make_ctb5_blob(b"x", date_len=0,
        location="/l2/")
    # CR / LF in the Date value: response splitting if it were ever emitted.
    cases["date-crlf"] = make_ctb5_blob(
        b"x", date_field=b"Thu, 01 Jan 2026 00:00:00\r\nX: y",
        location="/l2/")
    # NUL in the Date value: truncates the header on the wire.
    cases["date-nul"] = make_ctb5_blob(
        b"x", date_field=b"Thu, 01 Jan 2026 00:00:0\x00 GMT",
        location="/l2/")
    # A high-bit byte is outside the printable-ASCII range the check requires.
    cases["date-high-byte"] = make_ctb5_blob(
        b"x", date_field=b"Thu, 01 Jan 2026 00:00:00 GM\xff",
        location="/l2/")
    # Out-of-range role tag (HROLE_MAX is 3). restore_response_headers()
    # switches on this value with no validating default arm, so the walk is
    # the only thing standing between a forged tag and that switch.
    cases["role-out-of-range"] = make_ctb5_blob(
        b"x", headers={"Content-Type": "text/plain"},
        role_of={"content-type": 9},
        location="/l2/")
    cases["role-255"] = make_ctb5_blob(
        b"x", headers={"Content-Type": "text/plain"},
        role_of={"content-type": 255},
        location="/l2/")

    # The control: unspoiled, both builders give a blob that is served, so a
    # refusal below comes from what the case spoils.
    for name, blob in (("make", make_ctb5_blob(b"x", location="/l2/")),
                       ("head", _ctb5_head(0, 0, 1) + b"x")):
        uri = f"/l2/good-{name}"
        redis.cli("DEL", l2_key(uri), lock_key(uri))
        redis.set_raw(l2_key(uri), blob, 60_000)
        before = origin.hits_for("/good-")
        s, body, h = fetch(ng.port, uri)
        assert (s, body, h.get("x-cache")) == (200, "x", "HIT"), \
            f"good-{name}: a good planted blob was not served: {s} {body!r} {h}"
        assert origin.hits_for("/good-") == before, \
            f"good-{name}: went to the origin"

    for name, blob in cases.items():
        uri = f"/l2/bad-{name}"
        key = l2_key(uri)
        redis.cli("DEL", key, lock_key(uri))
        redis.set_raw(key, blob, 60_000)

        before = origin.hits_for("/bad-")
        s, body, h = fetch(ng.port, uri)
        assert s == 200, f"{name}: status {s}"
        assert body.startswith("gen-"), \
            f"{name}: served garbage body {body!r} from a malformed L2 blob"
        assert "x-cache" not in h, \
            f"{name}: malformed blob served as {h.get('x-cache')} (not a miss)"
        assert origin.hits_for("/bad-") == before + 1, \
            f"{name}: malformed blob did not fall through to origin"

        # Second read must succeed AND be a real HIT — the rejected blob must not
        # have poisoned L1, and the origin response is now legitimately cached.
        s2, body2, h2 = fetch(ng.port, uri)
        assert s2 == 200 and body2 == body and h2.get("x-cache") == "HIT", \
            f"{name}: L1 poisoned/uncacheable after reject (2nd read {s2}, " \
            f"x-cache={h2.get('x-cache')})"


def test_l2_get_serialized_size_cap(ng: Nginx, origin: Origin,
                                    redis: RedisServer) -> None:
    """CT-AUD31-REDIS-RSS: GET obeys the configured serialized-object cap.

    Exact 1 MiB remains a valid L2 HIT; boundary+1 falls through to origin.
    Parser units supply the malformed-length and one-byte-dribble controls.
    """
    directive = "cache_turbo_max_size 1m;"
    for value, accepted in (("0", False), ("65m", False),
                            ("1", True), ("64m", True)):
        result = _config_test_result(
            ng, lambda cfg, value=value: cfg.replace(
                directive, f"cache_turbo_max_size {value};", 1))
        assert (result.returncode == 0) is accepted, (
            f"cache_turbo_max_size {value} acceptance={result.returncode == 0}, "
            f"expected {accepted}:\n{result.stdout}")

    cap = 1024 * 1024
    overhead = len(make_ctb5_blob(b"",
        location="/l2/"))
    assert overhead < cap, "CTB5 fixture overhead unexpectedly exceeds cap"

    exact_uri = "/l2/redis-cap-exact"
    exact_body = b"x" * (cap - overhead)
    exact_blob = make_ctb5_blob(exact_body,
        location="/l2/")
    assert len(exact_blob) == cap, "exact-cap fixture is not exactly 1 MiB"
    redis.set_raw(l2_key(exact_uri), exact_blob, 60_000)

    origin_before = origin.hits
    s, body, headers = fetch(ng.port, exact_uri)
    assert s == 200 and headers.get("x-cache") == "HIT", \
        "a valid serialized object exactly at max_size was not served from L2"
    assert body.encode() == exact_body, "exact-cap L2 payload changed in transit"
    assert origin.hits == origin_before, "exact-cap L2 HIT consulted origin"

    over_uri = "/l2/redis-cap-over"
    over_blob = make_ctb5_blob(b"y" * (cap + 1 - overhead),
        location="/l2/")
    assert len(over_blob) == cap + 1, "over-cap fixture is not boundary+1"
    redis.set_raw(l2_key(over_uri), over_blob, 60_000)

    s, _, headers = fetch(ng.port, over_uri)
    assert s == 200 and "x-cache" not in headers, \
        "a boundary+1 serialized L2 object bypassed cache_turbo_max_size"
    assert origin.hits == origin_before + 1, \
        "oversize L2 object did not fall through to origin"


def test_l2_writer_serialized_size_cap(ng: Nginx, origin: Origin,
                                       redis: RedisServer) -> None:
    """CT-AUD31: headers count toward the same cap on the writer side."""
    uri = "/l2serialcap/manyhdr"
    key = l2_key(uri, prefix="ctsc:")
    redis.cli("DEL", key)
    before = origin.hits_for("manyhdr")

    first = fetch(ng.port, uri)
    settle: dict[str, tuple[int, int] | None] = {"prev": None}

    def serialcap_quiescent() -> bool:
        current = (_admin_lock_waits(ng, "/_cache_serialcap"),
                   _admin_stat(ng, "misses", "/_cache_serialcap"))
        stable = current == settle["prev"]
        settle["prev"] = current
        return stable

    assert wait_for(serialcap_quiescent, timeout=5.0, interval=0.05), \
        "serialized-cap zone did not quiesce after the first request"
    second = fetch(ng.port, uri)
    assert first[0] == 200 and second[0] == 200, \
        f"serialized-cap origin responses failed: {first[0]}, {second[0]}"
    assert "x-cache" not in first[2] and "x-cache" not in second[2], \
        "metadata+headers pushed the blob over cap but it was stored in L1"
    assert origin.hits_for("manyhdr") == before + 2, \
        "second over-cap request did not return to origin"
    assert not wait_for(lambda: redis.cli("EXISTS", key) == "1", timeout=1.0), \
        "metadata+headers pushed the blob over cap but it was stored in L2"


def test_sie_ttl_stored_in_blob(ng: Nginx, origin: Origin,
                                redis: RedisServer) -> None:
    """RFC-2 (CTB4): a response Cache-Control: stale-if-error=N is recorded as an
    ABSOLUTE serve-on-error window (fresh_ttl + N) in the blob's sie_ttl field at
    wire offset 40. Origin under /siettl/ emits max-age=60, stale-if-error=30;
    cache_turbo_valid 60s (honor_cc off, so fresh_ttl is the location 60s), so the
    stored blob carries fresh_ttl=60 and sie_ttl=90. This locks the CTB4 wire
    format + the response_sie parse; the serve-on-error consumer of sie_ttl lands
    in a follow-up."""
    # proxy_pass strips the /siettl/ location prefix, so the origin marker must
    # ride the request SUFFIX (origin sees /siettl-k1, not /k1).
    uri = "/siettl/siettl-k1"
    key = l2_key(uri)
    redis.cli("DEL", key)
    fetch(ng.port, uri)                            # miss -> store L1 + L2
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    blob = redis.get_raw(key)
    assert blob is not None and len(blob) >= 92, f"short/absent blob: {blob!r}"
    magic, version = struct.unpack("<IH", blob[:6])
    assert magic == 0x43544236, f"blob magic {magic:#x} != CTB6 (0x43544236)"
    assert version == 6, f"blob version {version} != 6"
    fresh_ttl, stale_ttl, sie_ttl = struct.unpack("<III", blob[32:44])
    assert fresh_ttl == 60, f"fresh_ttl {fresh_ttl} != 60 (location valid)"
    assert sie_ttl == 90, f"sie_ttl {sie_ttl} != fresh_ttl+30 (90)"
    assert stale_ttl >= fresh_ttl, \
        f"stale_ttl {stale_ttl} < fresh_ttl {fresh_ttl}"

    # A response WITHOUT stale-if-error carries sie_ttl == 0 (no serve-on-error
    # window beyond the normal stale window).
    uri2 = "/l2e/no-sie"
    key2 = l2_key(uri2)
    redis.cli("DEL", key2)
    fetch(ng.port, uri2)
    assert wait_for(lambda: redis.cli("EXISTS", key2) == "1"), \
        "control object never written to L2"
    blob2 = redis.get_raw(key2)
    assert blob2 is not None and len(blob2) >= 44
    (sie_ttl2,) = struct.unpack("<I", blob2[40:44])
    assert sie_ttl2 == 0, f"sie_ttl {sie_ttl2} != 0 for a no-SIE response"


def test_l2_retain_ttl_covers_sie(ng: Nginx, origin: Origin,
                                  redis: RedisServer) -> None:
    """S1.2: the L2 key's own retention (PX) must cover max(stale_window,
    sie_window), not stale_window alone. /l2sie/ sets stale_mult=1 (stale_window
    == fresh_ttl == 1s) and origin emits stale-if-error=3600 (sie_ttl = 3601s).
    Before the fix, retain_ttl was computed as stale_ttl(fresh_ttl, stale_mult)
    -- 1s here -- so the L2 key would already be gone (or close to it) by the
    time an origin failure past 1s needs to serve it from L2, even though the
    blob's own sie_ttl field says the object should still be servable. Negative
    control: reverting the retain_ttl fix in ngx_http_cache_turbo_module.c
    (passing stale_ttl(ttl, stale_mult) again instead of max(stale_window,
    sie_window)) makes this PTTL assertion fail (~1000ms instead of >3000s)."""
    uri = "/l2sie/l2sie-k1"
    key = l2_key(uri)
    redis.cli("DEL", key)
    fetch(ng.port, uri)                            # miss -> store L1 + L2
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    pttl = int(redis.cli("PTTL", key))
    # sie_ttl = fresh_ttl(1) + 3600 = 3601s; allow generous slack for test
    # wall-clock but stay far above the pre-fix ~1000ms stale_window truncation.
    assert pttl > 3000_000, \
        f"L2 key PTTL {pttl}ms truncated to stale_window, not covering " \
        f"stale-if-error window (expected >3,000,000ms, i.e. close to 3601s)"


def test_l2_sie_serve_survives_l1_purge(ng: Nginx, origin: Origin,
                                        redis: RedisServer) -> None:
    """S1.2 (behavioural complement to test_l2_retain_ttl_covers_sie, which only
    asserts the Redis PTTL): prove a user actually gets served during an origin
    outage once L1 is gone. Reuses the /l2sie/ marker (max-age=1,
    cache_turbo_stale_mult 1, origin stale-if-error=3600) -- a 3600s SIE window
    is far past this test's runtime, so it also satisfies the plan's "sleep past
    the stale window; ... within stale-if-error=30" shape without a fragile 30s
    sleep budget.

    Sequence: prime L1+L2 -> sleep past the 1s stale window (L1 now expired) ->
    purge L1 ONLY via the non-L2-aware /_cache admin endpoint (zone "main" has
    no cache_turbo_redis directive, so this purge cannot reach Redis) -> the L2
    key must still exist -> origin.fail = True -> a read must still get a 200
    with X-Cache: STALE-IF-ERROR, served out of L2.

    Negative control: revert S1.2 (retain_ttl back to stale_ttl(ttl,
    stale_mult) instead of max(stale_window, sie_window)) and the L2 key is
    already gone by the time of the purge/origin-fail step -> 502."""
    import json
    uri = "/l2sie/l2sie-sie1"
    key = l2_key(uri)
    redis.cli("DEL", key)

    s0, body0, h0 = fetch(ng.port, uri)            # miss -> store L1 + L2
    assert s0 == 200 and "x-cache" not in h0, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    time.sleep(1.3)                                # past the 1s stale window

    # L1-only purge: /_cache (zone "main") has no cache_turbo_redis directive,
    # so it cannot touch the L2 key -- only the L1 slot is dropped.
    s, b, _ = fetch(ng.port, f"/_cache?key={uri}", method="POST")
    assert s == 200 and json.loads(b)["purged"] == 1, f"L1 purge result: {s} {b}"
    assert redis.cli("EXISTS", key) == "1", \
        "L1-only purge must not have deleted the L2 key (test setup broken)"

    origin.fail = True
    try:
        s2, body2, h2 = fetch(ng.port, uri)
        assert s2 == 200, \
            f"origin down + L1 purged should still serve 200 from L2, got {s2}"
        assert h2.get("x-cache") == "STALE-IF-ERROR", \
            f"expected X-Cache: STALE-IF-ERROR from L2, got {h2.get('x-cache')}"
        assert body2 == body0, \
            f"served {body2!r}, expected the original primed body {body0!r}"
    finally:
        origin.fail = False
        drain_origin(origin)


def test_security_nav_headers_replay_byte_identical_l2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """HG-HDR-REPLAY-L2 (row 11): the same oracle as the L1 leg, but the HIT is
    an L2 promote. Prime stores L1+L2; an L1-only purge (the /_cache endpoint
    has no cache_turbo_redis, so it cannot reach Redis) leaves only the Redis
    blob; the next request must be served from L2 (zone l2_hits +1, origin not
    contacted) with every WWW-Authenticate / CSP / Report-To /
    Reporting-Endpoints / Refresh / Link line exactly once and byte-identical
    to the origin value, no added header beyond X-Cache/Age/Accept-Ranges, the
    same body, and no redirect. A follow-up L1 HIT must match too.

    Negative control: a staged test-side mutant that compares against an
    altered Link value (or expects Refresh twice) fails the commit hook."""
    import json
    uri = "/l2/hdrreplay-l2"
    key = l2_key(uri)
    redis.cli("DEL", key, lock_key(uri))

    miss = fetch_header_pairs(ng.port, uri)
    assert not any(k.lower() == "x-cache" for k, _ in miss[2]), \
        f"prime was not a MISS: {miss[2]!r}"
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    s, b, _ = fetch(ng.port, f"/_cache?key={uri}", method="POST")
    assert s == 200 and json.loads(b)["purged"] == 1, f"L1 purge result: {s} {b}"
    assert redis.cli("EXISTS", key) == "1", \
        "L1-only purge deleted the L2 key (test setup broken)"

    origin_before = origin.hits_for("hdrreplay-l2")
    hits_before = _admin_stat(ng, "hits")
    stale_before = _admin_stat(ng, "stale_serves")
    l2_before = _admin_stat(ng, "l2_hits")
    hit = fetch_header_pairs(ng.port, uri)
    assert [v for k, v in hit[2] if k.lower() == "x-cache"] == ["HIT"], \
        f"L2 promote was not a HIT: {hit[2]!r}"
    assert origin.hits_for("hdrreplay-l2") == origin_before, \
        "L2 promote reached the origin"
    assert _admin_stat(ng, "l2_hits") == l2_before + 1, \
        "HIT was not served from L2 (l2_hits did not move by 1)"
    assert _admin_stat(ng, "hits") == hits_before + 1, \
        "fresh L2 serve did not count as one fresh hit"
    assert _admin_stat(ng, "stale_serves") == stale_before, \
        "fresh L2 serve counted as stale"
    assert_hdr_replay_identical(miss, hit, "L2")

    again = fetch_header_pairs(ng.port, uri)          # now an L1 HIT
    assert [v for k, v in again[2] if k.lower() == "x-cache"] == ["HIT"], \
        f"follow-up was not exactly one HIT: {again[2]!r}"
    assert origin.hits_for("hdrreplay-l2") == origin_before, \
        "follow-up reached the origin"
    # L1 serve, not a second Redis replay: l2_hits unchanged since the promote.
    assert _admin_stat(ng, "l2_hits") == l2_before + 1, \
        "follow-up was an L2 serve, not an L1 HIT (l2_hits moved again)"
    assert_hdr_replay_identical(miss, again, "L2-then-L1")


def test_l2_stale_refetch_does_not_stall_on_lock(ng: Nginx, origin: Origin,
                                                 redis: RedisServer) -> None:
    """V-HANG-2: a request that finds an entry past its stored stale window must
    go to the origin PROMPTLY, not sit in the cold-miss wait loop until the
    cross-node NX lock expires.

    The trap: the winner takes `SET <prefix>lock:<hex> NX PX <lock_ttl*1000>`
    (default 5s) and a winner that fills L2 releases it ONLY by PX expiry,
    because an early unlock would re-open the dogpile window. The one early
    release is the owner-checked error-path unlock (redis.c redis_unlock(),
    CT-ALLOC-FAIL-LOCK-HELD): an EVAL that deletes the lock only if it still
    holds this request's owner value, for a winner whose store failed and so
    will never write L2. This test's winner stores fine, so its lock stays
    until PX expiry. That is fine as long as waiters can serve the fill. But
    /l2sie/ sets cache_turbo_stale_mult 1, so stale_window == fresh_ttl == 1s:
    ~1s after the winner stores, the object is UNSERVEABLE while its lock is
    still alive for ~4s more. Every request in that gap lost the NX, entered
    ngx_http_cache_turbo_cold_wait(), re-polled L2 every 100ms
    (LOCK_POLL_MS), got the same unserveable blob back each time, and only
    reached the origin after the full lock_timeout (default 5000ms).

    That is a ~5s user-visible stall on a healthy origin with a healthy cache.
    It also made test_l2_sie_serve_survives_l1_purge look like a flaky timeout,
    because HTTP_TIMEOUT is also 5s -- the client lost that dead heat.

    ⚠ ASSERT ON WALL-CLOCK, not just status. With the bug present this request
    still returns 200, just ~5.05s later, so a status-only assertion passes
    with the bug fully restored.

    Negative control: revert the `ctx->l2_present_unserveable` give-up in
    cold_wait (module.c) -- e.g. `if (0 && ctx->waiting && ...)` -- and the
    elapsed assertion below fails at ~5.0s while every other assertion here
    still passes."""
    uri = "/l2sie/l2sie-nostall"
    key = l2_key(uri)
    redis.cli("DEL", key)

    s0, _, _ = fetch(ng.port, uri)              # miss -> store L1 + L2, takes NX
    assert s0 == 200, f"prime should reach origin, got {s0}"
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    # Past the 1s stale window but well inside the 5s lock PX: the exact gap
    # where the winner's lock is still held and its object is unserveable.
    time.sleep(1.3)

    # sleep() only guarantees a LOWER bound. If the box stalls long enough for
    # the 5s lock PX to expire before the fetch below, the request no longer
    # meets a held lock and the test passes without exercising the window it
    # exists to cover. Assert the lock is still alive, with enough margin left
    # that a stall could not be mistaken for a healthy sub-2s response.
    lock_pttl = int(redis.cli("PTTL", lock_key(uri)))
    assert lock_pttl > 2000, (
        f"cross-node lock has only {lock_pttl}ms left (or is gone: -2). The "
        f"unserveable-object/held-lock window has already closed, so this run "
        f"would not exercise V-HANG-2 at all.")

    t0 = time.time()
    s1, _, _ = fetch(ng.port, uri)
    elapsed = time.time() - t0

    assert s1 == 200, f"stale refetch should serve 200 from origin, got {s1}"
    # lock_timeout defaults to 5000ms; the stall was the FULL window. A healthy
    # refetch is ~50ms here, so 2s is far above real latency and far below the
    # 5s bug -- it cannot pass with the give-up removed. Scaled by
    # ASAN_TIME_SCALE (FLAKE-ASAN-TIMING-BAND): unscaled outside a sanitizer
    # run; ASAN_TIME_SCALE is kept low enough (2.0) that the scaled budget
    # (4.0s) still stays below the 5s bug window it must distinguish from.
    budget = 2.0 * sanitizer_time_scale()
    assert elapsed < budget, (
        f"stale refetch took {elapsed:.2f}s -- it stalled in the cold-miss wait "
        f"loop waiting out the cross-node NX lock (V-HANG-2). Expected "
        f"<{budget:.1f}s; the bug parks for the full lock_timeout (~5s).")

    drain_origin(origin)


def _expired_l2_burst_leg(
        ng: Nginx, origin: Origin, redis: RedisServer, uri: str) -> None:
    """Burst of 40 on a key whose L2 object is present but too old to serve."""
    key = l2_key(uri)
    redis.cli("DEL", key)

    s0, _, _ = fetch(ng.port, uri)              # miss -> store L1 + L2, takes NX
    assert s0 == 200, f"prime should reach origin, got {s0}"
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"

    # Age the L2 blob past its stale window WITHOUT waiting for it: rewrite
    # `created` (i64 @24) to 60s ago. fresh_ttl is 30 and stale_mult 1 makes
    # stale_ttl 30, so the object is now PRESENT-but-UNSERVEABLE -- exactly the
    # state that arms l2_present_unserveable on the very first L2 lookup.
    blob = redis.get_raw(key)
    assert blob is not None and len(blob) >= 44, f"short/absent blob: {blob!r}"
    fresh_ttl, stale_ttl, _sie = struct.unpack("<III", blob[32:44])
    assert fresh_ttl == 30 and stale_ttl == 30, (
        f"/sfgu/ fixture drifted: fresh_ttl={fresh_ttl} stale_ttl={stale_ttl}, "
        f"expected 30/30 (valid 30s + stale_mult 1). Without stale_ttl == "
        f"fresh_ttl the aged blob is still serveable and this test is vacuous.")

    # ⚠ ORDER MATTERS. PURGE is L2-aware -- it DELETEs the Redis key too -- so
    # the L1 drop has to happen BEFORE the aged blob is written, or the setup
    # deletes the very object under test and the burst sees a plain cold miss.
    s_p, b_p, _ = fetch_raw(ng.port, uri, method="PURGE")
    assert s_p == 200, f"PURGE status {s_p}: {b_p}"
    wait_for_l2_absent(redis, key, what="PURGE of /sfgu/ before the aged write")
    aged = blob[:24] + struct.pack("<q", int(time.time()) - 60) + blob[32:]
    redis.set_raw(key, aged, 3_600_000)
    wait_for_l2(redis, key, aged, what="aged blob for /sfgu/ give-up")

    base = origin.hits
    waits0 = _admin_lock_waits(ng)

    # ⚠ PRECONDITION, not decoration. The lock_waits assert at the end of this
    # test is a LIVENESS proxy ("someone actually parked"), and it is only
    # meaningful while the winner's origin fetch is still in flight when the
    # stragglers arrive. With an INSTANT origin the winner fills L1 first, the
    # rest take CLAIM_FRESH without ever entering cold_wait(), and the delta
    # decays toward 0 -- a test-harness artefact that looks exactly like a
    # single-flight defect (SUITE-8).
    #
    # Measured on this burst, pinned to 2 cores: delay=0.05 gives a lock_waits
    # delta of 39/39/39, delay=0.0 gives 39/23/8 -- same regens==1 (the module
    # is correct either way), but the margin erodes to near-zero. CI's slower
    # single-process ASan arm is where 8 becomes 0.
    #
    # This tripped because the autotune tests upstream in run_all() borrow
    # origin.delay and used to restore it to a hardcoded 0.0 instead of the
    # suite baseline. Origin.reset_delay() now restores the real default; this
    # assert makes a regression of that fail HERE, loudly, instead of showing up
    # as a rare unexplained flake in the assertion below.
    assert origin.delay > 0, (
        f"origin.delay is {origin.delay}: an instant origin leaves no "
        f"regeneration window for the losers to park in, making the lock_waits "
        f"liveness assert below vacuous. An upstream test borrowed origin.delay "
        f"and did not restore it via origin.reset_delay().")

    # All 40 readers rendezvous at the barrier before hitting the key, so they
    # reach the cold-miss claim inside the same window. Without this the burst
    # can legitimately produce ZERO waiters: a regen here stays fresh for 30s,
    # so once the winner's fill lands in L1 every later reader takes the
    # CLAIM_FRESH path (module.c) and serves from L1 *without entering
    # cold_wait()* -- the only site that increments lock_waits. On a loaded
    # runner, thread start-up is staggered enough for the winner to finish
    # before any other thread reaches the claim, leaving regens == 1 (a correct
    # collapse) but the lock_waits delta at 0 -- failing the liveness assert
    # below for a race in the test rather than a defect in the module.
    readers = 40
    barrier = threading.Barrier(readers)

    def _burst_reader(_i: int) -> tuple[int, bytes, dict]:
        barrier.wait()
        return fetch(ng.port, uri)

    with concurrent.futures.ThreadPoolExecutor(max_workers=readers) as pool:
        results = list(pool.map(_burst_reader, range(readers)))

    assert {r[0] for r in results} == {200}, \
        f"expired-L2 burst returned {set(r[0] for r in results)}"

    # A regen here stays fresh for 30s, so after the first one every other
    # reader can be served: extra origin fetches are genuine single-flight
    # failures, not re-expiry. The bound is loose for a reader that arrives after
    # a claim ended -- but with the gate wrongly on ctx->waiting all 40 bypass
    # the wait loop and reach the origin.
    regens = origin.hits - base
    assert regens <= 5, (
        f"expired-L2 burst stampeded: {regens} origin fetches for 40 readers. "
        f"The V-HANG-2 give-up fired for requests that lost the claim on this "
        f"box, on the first pass or on a re-poll, instead of only for one that "
        f"lost the cross-node lock.")

    # ...and it must collapse VIA the wait path, not by luck: at least one
    # request has to have actually parked. Without this the assertion above
    # could pass on a run where the requests merely serialised.
    assert _admin_lock_waits(ng) - waits0 > 0, \
        "no requests waited — single-flight did not engage on the expired-L2 burst"

    drain_origin(origin)


def test_l2_unserveable_giveup_still_single_flights(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """V-HANG-2 guard rail: the give-up must not defeat cold-miss single-flight.

    The V-HANG-2 fix lets a cold-miss waiter stop parking once it sees the key
    PRESENT in L2 but past its stored stale window -- the fill it was waiting
    for has already landed, so further polling only burns lock_timeout.

    ⚠ That inference is valid ONLY on a cold-wait RE-POLL. The set site
    (module.c, the L2-hit-but-expired branch) fires on ANY L2 lookup, including
    the very first one. If the give-up is gated on `ctx->waiting`, it guards
    nothing: cold_wait() sets `waiting = 1` a few lines ABOVE the check, so it
    is unconditionally true on first entry too. A CLAIM_LOSER then reads the
    same expired blob on its FIRST pass -- before the winner has written
    anything -- gives up immediately, and goes straight to the origin. Every
    loser in a burst does the same, so the whole burst stampedes.

    Hence the real gate is `ctx->wait_polled`, set at the park site only after
    the timer is armed.

    ⚠ It deliberately does NOT reuse /l2sie/. That location sets
    cache_turbo_valid 1s, so a regenerated entry is stale again within the
    burst and 40 origin fetches is CORRECT behaviour there -- verified by
    running this exact burst against stock: identical counts (40 regens, 40
    lock_waits). A stampede assertion on /l2sie/ would fail on fixed and stock
    alike and prove nothing.

    /sfgu/ instead has fresh_ttl 30s with stale_mult 1, so once the primed entry
    is unserveable, any regen stays fresh for the whole burst -- every extra
    origin fetch is then a genuine single-flight failure. The entry is aged by
    rewriting the blob's `created` field (i64 at offset 24) rather than by
    sleeping 30s.

    Negative control: relax the gate back to `ctx->waiting` in cold_wait
    (module.c) and the `regens` assertion below fails, while
    test_l2_stale_refetch_does_not_stall_on_lock above still passes -- the two
    tests pin opposite edges of the same branch.

    The burst runs twice. With the suite's 50 ms origin the winner is done before
    the first L2 re-poll (100 ms), so a waiter never sees the old blob again. With
    a 600 ms origin every waiter re-polls while the winner is still fetching and
    finds the aged blob each time. Negative control for that leg: drop `lock_done`
    from the give-up condition in cold_wait()."""
    _expired_l2_burst_leg(ng, origin, redis, "/sfgu/sfgu-k1")

    origin.delay = 0.6
    try:
        _expired_l2_burst_leg(ng, origin, redis, "/sfgu/sfgu-slow")
    finally:
        origin.reset_delay()

    _cold_wait_late_timer_leg(ng, origin, redis)
    _cold_wait_takeover_leg(ng, origin, redis)
    _cold_wait_takeover_leg(ng, origin, redis, kept_node=True)
    _cold_wait_lease_leg(ng, origin, redis)
    _cold_wait_deadline_leg(ng, origin, redis)


def _errlog_l2_promote_rc_in_window(ng: Nginx, start: int) -> list[int]:
    """AUD-L2-PROMOTE-RACE oracle: every `cache_turbo: test_l2_promote_rc=<N>`
    value logged strictly after byte offset `start`, in emission order. NGX_OK
    is 0 and NGX_DECLINED is -5 in nginx's ngx_int_t space, so this also
    accepts a leading '-'. Mirrors _errlog_sie_unconsumed_in_window's
    window-bracketing discipline exactly (see that function's docstring for
    why: attributing a debug/notice line to the wrong concurrent request is
    the failure mode this guards against)."""
    log = ng.root / "logs" / "error.log"
    try:
        with log.open("rb") as f:
            f.seek(start)
            tail = f.read()
    except OSError as exc:
        raise AssertionError(f"error.log unreadable: {exc}") from None
    text = tail.decode("utf-8", errors="replace")
    return [int(m) for m in
            re.findall(r"cache_turbo: test_l2_promote_rc=(-?\d+)", text)]


def test_l2_promote_race_never_overwrites_newer_l1_entry(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """AUD-L2-PROMOTE-RACE: the L2 GET is async -- it parks the request (zone
    mutex NOT held) and resumes it when the redis reply lands. On resume, the
    pre-fix code promoted the L2 blob into L1 unconditionally, so a slow L2
    reply could overwrite a NEWER origin response that landed in L1 while the
    first request was parked. store_if(..., STORE_IF_NEWER) closes that by
    deciding "is the resident entry newer?" and writing under ONE lock hold.

    WHY NOT A PLAIN BLACK-BOX TIMING RACE: the actual window this fix closes
    is the gap between the resumed handler's own (already-unlocked) L1
    re-check and its store_if() call -- pure CPU, no I/O, no yield point in
    between (confirmed: firing a concurrent write any time before the L2
    reply arrives is simply seen by that SAME re-check on resume and short-
    circuits the promote call entirely, producing "L1 HIT (fresh)" and never
    reaching the vulnerable line -- that dead end was tried and measured
    before landing on this design). No amount of delaying the L2 GET itself
    (redis DEBUG SLEEP, a slow origin, etc.) can widen a gap with no yield
    point in it. cache_turbo_test_l2_promote_hold_ms (TEST_FAULTS-only, module.c
    ~L2-promote site) blocks the CURRENT worker for a bounded, deterministic
    window at EXACTLY that gap via a plain ngx_msleep -- it stalls only this
    worker's own event loop, so with 4 workers configured a concurrent
    request lands on a different worker and is unaffected.

    Two-part oracle, matching the item's explicit requirement to distinguish
    "declined" from "never reached": the NOTICE-level `test_l2_promote_rc=`
    line (module.c, right after the store_if() call, inside TEST_FAULTS) is
    asserted PRESENT (an absent line fails, never reads as anything) and
    equal to NGX_DECLINED. A black-box read of the final L1 body is used
    alongside it, since it is independently reachable here (unlike the
    unconsumed-buffer case _errlog_sie_unconsumed_in_window's sibling
    docstring explains): the body proves the DECLINED promote was correct
    behaviour (the newer entry, not the stale L2 blob, is what gets served),
    while the log line proves the guarded branch, specifically, is what
    produced it -- a passing body check with an absent/wrong log line would
    mean the assertion is passing for an unrelated reason and must fail.

    Sequence:
      1. Seed L2 (only) with body A by writing it through the module on a
         throwaway URI sharing /l2promo/'s config, then copying the raw blob
         bytes into THIS test's key via redis.set_raw() -- keeps the exact
         on-wire blob format (module-produced) while leaving /l2promo/x's own
         L1 slot virgin, so the very first real read of it is a guaranteed
         cold L1 miss that must consult L2.
      2. Fire the L2-bound read in the background; it parks on the L2 GET,
         resumes, and -- because /l2promo/ sets
         cache_turbo_test_l2_promote_hold_ms -- blocks its own worker for
         2000ms immediately before the promote decision.
      3. While it is held, fire the bypass read on the SAME key (never
         touches redis, reaches origin fast, stores body B into L1 via a
         plain unconditional store() -- on a different nginx worker).
      4. The held worker wakes, decides (L1 now holds B, newer than the L2
         blob) and must DECLINE the promote. A follow-up plain read must
         still see body B, never body A; the NOTICE line must read
         NGX_DECLINED.

    Skipped in single-process mode (the ASan single-process job), which runs
    `workers = 1`. Step 3 requires the concurrent bypass write to land on a
    DIFFERENT worker while this one is inside its ngx_msleep; with one worker
    that write cannot be serviced until the hold expires, by which point the
    promote has already been decided against an L1 slot that still holds
    nothing newer -- the promote is then correctly allowed and the oracle
    reads NGX_OK. That is the harness losing the race setup, not the fix
    regressing, so asserting it here would be asserting a property this
    configuration cannot express. The multi-worker Runtime and ASan
    multi-worker jobs both exercise it for real."""
    if ng.single_process:
        return

    uri = "/l2promo/x"
    seed_uri = "/l2promo/seed-for-x"
    key = l2_key(uri)
    redis.cli("DEL", key)

    # Produce a module-correct blob for body A on a THROWAWAY key (own L2
    # slot), then copy its raw bytes into uri's L2 slot directly -- this
    # leaves /l2promo/x's L1 completely virgin (never touched), which is what
    # forces the first real read of it through the cold-L1-miss -> L2-consult
    # path rather than serving a live L1 HIT.
    s0, bodyA, _ = fetch(ng.port, seed_uri)
    assert s0 == 200 and bodyA, f"seed prime failed: {s0} {bodyA!r}"
    seed_key = l2_key(seed_uri)
    assert wait_for(lambda: redis.cli("EXISTS", seed_key) == "1"), \
        "seed body never reached L2"
    blobA = redis.get_raw(seed_key)
    assert blobA is not None, "could not read back the seed L2 blob"

    # AGE the blob's `created` stamp (u64 LE at byte offset 24, per
    # ngx_http_cache_turbo_blob_hdr_write / blob_validate -- no checksum
    # covers the header, so a direct byte patch is safe and does not need to
    # re-derive anything else) by 25s BEFORE seeding it into L2. This is what
    # makes STORE_IF_NEWER's comparison unambiguous regardless of scheduling
    # jitter: the promoted blob's remaining freshness (rem_fresh = fresh_ttl -
    # age) is forced to ~5s while the bypass write's fresh_until (anchored
    # fresh, cache_turbo_valid 30s from ITS OWN write time) is ~30s out -- a
    # >20s margin, immune to any sub-second timing wobble. Without this the
    # seed and the bypass write land within a few hundred ms of each other
    # (both use the same 30s TTL), so "is the resident entry newer" turns on
    # exactly the race's own jitter and the assertion flakes both ways
    # (measured: NGX_OK observed on an unaged blob in ~2 of 5 runs).
    assert len(blobA) >= 32, f"seed blob too short to carry a header: {blobA!r}"
    created = int.from_bytes(blobA[24:32], "little")
    aged_created = created - 25
    blobA = blobA[:24] + aged_created.to_bytes(8, "little") + blobA[32:]

    redis.set_raw(key, blobA, 30_000)
    wait_for_l2(redis, key, blobA, what="L2 seed for /l2promo/x")

    window_start = _errlog_window_start(ng)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        # Parked read: /l2promo/x's L1 slot is virgin, so this is a
        # guaranteed cold L1 miss -> L2 GET -> resume -> held for 2000ms
        # (cache_turbo_test_l2_promote_hold_ms) right before the promote
        # decision.
        held_fut = pool.submit(fetch, ng.port, uri)

        # Give the held request time to actually park on L2, resume, and
        # enter the hold -- comfortably under the 2000ms hold itself (wide
        # margin against redis round-trip / scheduler jitter on a loaded CI
        # box), so the bypass write below reliably lands INSIDE the window.
        time.sleep(0.5)

        # Concurrent newer write: bypass never touches redis or the hold
        # (different code path entirely), so it proceeds immediately on
        # whichever worker picks it up -- almost certainly a different one
        # from the held request, since that worker's event loop is blocked.
        s_bp, bodyB, _h_bp = fetch(ng.port, uri + "?nocache=1")
        assert s_bp == 200 and bodyB, f"bypass write failed: {s_bp} {bodyB!r}"
        assert bodyB != bodyA, \
            "bypass must hit the origin for a fresh body, not replay bodyA"

        s_held, _b_held, _h_held = held_fut.result(timeout=10)

    assert s_held == 200, f"held L2 read returned {s_held}, expected 200"

    # Oracle part 1: the NOTICE line must be PRESENT and read NGX_DECLINED.
    # Absent is a FAIL, never read as 0/NGX_OK -- see the docstring on why an
    # absent line cannot be trusted as "the guard passed".
    rcs = _errlog_l2_promote_rc_in_window(ng, window_start)
    assert rcs, (
        "no 'cache_turbo: test_l2_promote_rc=' line found in this request's "
        "error.log window -- the oracle line is MISSING, which must fail "
        "(never silently read as declined): either TEST_FAULTS is not "
        "actually compiled in, or the L2-promote branch was never entered "
        "for this request")
    NGX_DECLINED = -5
    assert all(v == NGX_DECLINED for v in rcs), (
        f"L2 promote was not declined: test_l2_promote_rc values in window = "
        f"{rcs} (NGX_DECLINED == {NGX_DECLINED}) -- the race was not closed, "
        f"a slow L2 reply was allowed to promote over a newer L1 entry")

    # Oracle part 2 (black-box, reachable here unlike the SIE-buffer case):
    # a follow-up plain read must see bodyB (the newer L1 entry), never
    # bodyA (the stale L2 blob). Under the pre-fix bug this comes back with
    # bodyA instead -- exactly the race AUD-L2-PROMOTE-RACE exists to close.
    s_final, b_final, _h_final = fetch(ng.port, uri)
    assert s_final == 200, f"final read returned {s_final}, expected 200"
    assert b_final == bodyB, (
        f"final L1 body was overwritten by the slow L2 promote: "
        f"got {b_final!r}, expected the newer bypass body {bodyB!r} "
        f"(bodyA was {bodyA!r})"
    )


def test_request_cc_serve_verdict_l2(ng: Nginx, origin: Origin,
                                     redis: RedisServer) -> None:
    """C-S5-a: RFC-1 request Cache-Control serve verdict evaluated on the L2
    (Redis) arm at module.c:5296, NOT the L1 site at :4813 the existing
    /reqcc/ + /reqccst/ tests exercise (neither location there carries
    cache_turbo_redis, so the L2 branch has zero runtime coverage otherwise).

    An L2 entry can be younger than the L1 copy (a peer refreshed it), so its
    own age (bh.created / bh.fresh_ttl) has to be re-verdicted independently.

    PURGE on /reqccl2/ is L2-AWARE (it DELs the Redis key too, see
    ngx_http_cache_turbo_purge_request / module.c:1711), so it cannot be used
    to drop L1 while leaving L2 populated -- it empties both. Instead: prime,
    capture the stored blob's raw bytes via GET, PURGE to clear both tiers,
    then write the SAME blob bytes back into L2 only via raw SET (mirrors the
    /sfgu/ precedent's "aged blob written directly to L2" technique). L1 is
    now empty and L2 holds the object, so any read is forced through the L2
    verdict at module.c:5296.

    Two-sided: a Cache-Control bound the L2 entry FAILS must revalidate at
    origin (req_reval, observable as a body change / non-HIT status); a
    request that does not conflict must still serve the stored L2 copy."""
    uri = "/reqccl2/reqccl2-k1"
    key = l2_key(uri)
    redis.cli("DEL", key)

    # prime: miss -> stored in both L1 and L2
    s0, base, _ = fetch(ng.port, uri)
    assert s0 == 200, f"prime should reach origin, got {s0}"
    assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
        "object never written to L2"
    blob = redis.get_raw(key)
    assert blob is not None and len(blob) >= 44, f"short/absent blob: {blob!r}"

    def _drop_l1_keep_l2() -> None:
        """PURGE clears L1 AND L2 (module.c:1711); re-write the captured blob
        straight into L2 afterwards so only L1 stays empty.

        ⚠ The PURGE-side L2 DEL is FIRE-AND-FORGET: the 200 is written from the
        L1 count and does not await Redis (see the purge completion comment,
        "L2 deletions are fire-and-forget and not reflected in {"purged":N}").
        So the DEL can land AFTER our set_raw() and delete the very blob under
        test -- an unrecoverable loss that wait_for_l2() below can only report
        as `observed (absent): None`, never wait out. Observed as an ASan
        single-process red on run 31464424090. Wait for the DEL to be OBSERVED
        (key gone) before writing, so the two operations cannot interleave."""
        s_p, b_p, _ = fetch_raw(ng.port, uri, method="PURGE")
        assert s_p == 200, f"PURGE status {s_p}: {b_p}"
        assert wait_for(lambda: redis.cli("EXISTS", key) == "0"), \
            "PURGE's fire-and-forget L2 DEL never landed; writing the blob " \
            "back now would race it and could be deleted after the fact"
        redis.set_raw(key, blob, 3_600_000)
        wait_for_l2(redis, key, blob,
                    what="L2 restore after PURGE on /reqccl2/")

    _drop_l1_keep_l2()

    # plain read (no request Cache-Control): must still be served from the
    # stored L2 copy -- proves the passing/no-bound arm fills L1 from L2
    # rather than always refetching.
    s1, b1, h1 = fetch(ng.port, uri)
    assert s1 == 200 and b1 == base, \
        f"plain re-read after L1 drop should replay the L2-stored body, " \
        f"got status={s1} body_changed={b1 != base}"
    assert h1.get("x-ct-status") in ("HIT", "STALE"), \
        f"plain re-read should be served from L2 (HIT/STALE), got " \
        f"{h1.get('x-ct-status')}"

    # drop L1 again (the read above refilled it) so the next read is also
    # forced through the L2 verdict.
    _drop_l1_keep_l2()

    # min-fresh=999: client wants >=999s of remaining freshness. NOTE: this
    # (not max-age=0) is the correct failing bound here -- max-age=0 is
    # intercepted unconditionally by ngx_http_cache_turbo_request_revalidate()
    # at module.c:4473, BEFORE the L1 lookup even runs, so it never reaches
    # the L2 verdict site at :5296 at all (confirmed via error.log: it logs
    # "request no-cache -> origin (revalidate)", not an L2 verdict line). The
    # L2 entry has at most 30s of remaining freshness -> l2_fresh_ok=0; no
    # max-stale -> l2_stale_ok=0 -> req_reval=1 -> refetch from origin instead
    # of serving the rejected L2 copy.
    s2, b2, h2 = fetch(ng.port, uri,
                       headers={"Cache-Control": "min-fresh=999"})
    assert s2 == 200, f"revalidated read should still be 200, got {s2}"
    assert b2 != base, \
        "min-fresh=999 must revalidate the L2 copy at origin (new body), " \
        "not replay the rejected stored blob"
    assert h2.get("x-ct-status") != "HIT", \
        f"min-fresh=999 must refuse the L2-served HIT, got " \
        f"{h2.get('x-ct-status')}"

    drain_origin(origin)


def tag_key(name: str, prefix: str = "ct:") -> str:
    """Mirror the module's tag-set key: <prefix>tag:<name>."""
    return f"{prefix}tag:{name}"


def test_l2_tag_truncation_warns(ng: Nginx, origin: Origin,
                                 redis: RedisServer) -> None:
    """MAX_TAGS (16) is a deliberate DoS bound -- the tag value is
    upstream-controlled, and each tag costs its own Redis op, so an unbounded list
    would let one response fire a connection storm (PERF-2). The bound stays.

    But hitting it SILENTLY is a correctness trap, and a real one: a Magento
    category page emits one cat_p_<id> tag PER PRODUCT, so a 40-product page
    overflows 16 and the tags past the cap are never indexed. A later purge of one
    of those tags then does NOT invalidate the page -- the operator gets stale
    content with no signal anywhere. This pins the WARNING that makes the
    truncation diagnosable.

    Asserted positively (see lessons.md): we require the warning TEXT to appear,
    and we require it NOT to appear for an exactly-at-the-cap value -- a warning
    that always fires is as useless as one that never does."""
    logf = ng.root / "logs" / "error.log"

    def log_text() -> str:
        return (logf.read_text(encoding="utf-8", errors="replace")
                if logf.exists() else "")

    # Exactly 16 tags -- at the cap, nothing dropped, must NOT warn. Append a
    # trailing separator so this also exercises the "skip trailing separators
    # before deciding s < e" arm -- without it, a value ending right after the
    # 16th tag never reaches that code path and the arm goes unexercised.
    before = len(log_text())
    at_cap = ",".join(f"t{i}" for i in range(16)) + ", "
    fetch(ng.port, f"/l2tcap/at-cap?t={at_cap}")
    time.sleep(0.3)
    new = log_text()[before:]
    assert "tag list truncated" not in new, \
        ("a value with exactly MAX_TAGS tags drops nothing and must NOT warn -- "
         "a warning that always fires teaches the operator to ignore it")

    # 17 tags -- one over. The 17th is silently unindexed, so it MUST warn.
    before = len(log_text())
    over = ",".join(f"x{i}" for i in range(17))
    fetch(ng.port, f"/l2tcap/over-cap?t={over}")
    time.sleep(0.3)
    new = log_text()[before:]
    assert "tag list truncated" in new, \
        ("17 tags overflow the 16-tag cap: the 17th is NOT indexed and a purge of "
         "it will NOT invalidate the entry. That must be logged, or the operator "
         "sees stale content with no signal. Missing warning in:\n" + new[-800:])
    assert "/l2tcap/over-cap" in new, \
        "the truncation warning must name the URI it dropped tags for"

    # And the dropped tag really is absent from the index -- the warning is not
    # cosmetic, it is reporting a real loss of purgeability.
    assert redis.cli("EXISTS", tag_key("x16")) == "0", \
        "the 17th tag must not be indexed (it is past the cap)"
    assert redis.cli("EXISTS", tag_key("x0")) == "1", \
        "tags within the cap must still be indexed"
    drain_origin(origin)


def test_l2_tag_overlong_warns(ng: Nginx, origin: Origin,
                               redis: RedisServer) -> None:
    """CR297-TAGLEN: a single tag longer than MAX_TAG_LEN (128) is silently
    dropped by _tag_split() -- unlike the MAX_TAGS count cap, this drop still
    advances the tokeniser's cursor past the whole token, so the caller's
    `s < e` count-cap check structurally cannot see it. The entry becomes
    unpurgeable on that tag with no signal anywhere. This pins the warning
    that makes the drop diagnosable, at the point it actually happens."""
    logf = ng.root / "logs" / "error.log"

    def log_text() -> str:
        return (logf.read_text(encoding="utf-8", errors="replace")
                if logf.exists() else "")

    # A normal, well-within-limit tag alongside one long tag must NOT warn
    # for the short tag and must NOT drop it.
    before = len(log_text())
    redis.cli("DEL", tag_key("short"))
    fetch(ng.port, "/l2tcap/overlong-ok?t=short")
    time.sleep(0.3)
    new = log_text()[before:]
    assert "exceeds NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN" not in new, \
        "a tag within the length limit must not warn"
    assert wait_for(
        lambda: redis.cli("SISMEMBER", tag_key("short"),
                           l2_key("/l2tcap/overlong-ok")) == "1"), \
        "in-limit tag must still be indexed"

    # One tag of 129 bytes (one over MAX_TAG_LEN=128) -- silently dropped
    # pre-fix, must now warn naming the length and the limit.
    before = len(log_text())
    long_tag = "y" * 129
    redis.cli("DEL", tag_key(long_tag))
    fetch(ng.port, f"/l2tcap/overlong-drop?t={long_tag}")
    time.sleep(0.3)
    new = log_text()[before:]
    assert "exceeds NGX_HTTP_CACHE_TURBO_MAX_TAG_LEN=128" in new, \
        ("a 129-byte tag exceeds the 128-byte MAX_TAG_LEN and is dropped -- "
         "that must be logged, or the operator sees stale content with no "
         "signal. Missing warning in:\n" + new[-800:])
    assert "length 129" in new, \
        "the warning must name the tag's own length, not just the limit"
    assert "/l2tcap/overlong-drop" in new, \
        "the warning must name the URI it dropped the tag for"
    assert redis.cli("EXISTS", tag_key(long_tag)) == "0", \
        "the over-long tag must not be indexed"
    drain_origin(origin)


def test_l2_tag_add_on_store(ng: Nginx, origin: Origin,
                             redis: RedisServer) -> None:
    """v2c: a tagged store SADDs the object's L2 key into every tag set named by
    cache_turbo_tag, and bounds the set's lifetime with an EXPIRE."""
    redis.cli("DEL", tag_key("blog"), tag_key("news"))
    uri = "/l2t/article"
    s, _, h = fetch(ng.port, uri)                  # miss -> origin -> store+tag
    assert s == 200 and "x-cache" not in h, "tagged prime should miss to origin"

    okey = l2_key(uri)
    # SADD is fire-and-forget; let it land
    assert wait_for(lambda: redis.cli("SISMEMBER", tag_key("blog"), okey) == "1"), \
        "object key never joined tag set 'blog'"
    assert redis.cli("SISMEMBER", tag_key("news"), okey) == "1", \
        "object key missing from second tag set 'news'"
    # EXPIRE applied to the tag set (bounded lifetime)
    pttl = int(redis.cli("PTTL", tag_key("blog")))
    assert pttl > 0, f"tag set has no TTL (PTTL={pttl})"


def test_l2_tag_purge(ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """P4: purge-by-tag drops every tagged object from BOTH tiers and removes
    the tag set. Two objects share tag 'news'; one POST clears them all."""
    redis.cli("DEL", tag_key("blog"), tag_key("news"))
    u1, u2 = "/l2t/p1", "/l2t/p2"
    body1, body2 = {}, {}
    for u, store in ((u1, body1), (u2, body2)):
        _, b, _ = fetch(ng.port, u)                # miss -> origin -> store+tag
        store["body"] = b
        _, _, h = fetch(ng.port, u)
        assert h.get("x-cache") == "HIT", f"{u} should be cached (L1) before purge"
    assert wait_for(lambda: redis.cli("SCARD", tag_key("news")) == "2"), \
        "both objects should be in tag set 'news'"

    s, b, _ = fetch(ng.port, "/_cache_l2?tag=news", method="POST")
    assert s == 200, f"tag purge status {s}"
    assert json.loads(b)["purged"] == 2, f"expected 2 purged, got {b}"

    # both objects gone from L2, and the tag set itself deleted
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(u1)) == "0"
                    and redis.cli("EXISTS", l2_key(u2)) == "0"), \
        "tagged objects not removed from L2"
    assert wait_for(lambda: redis.cli("EXISTS", tag_key("news")) == "0"), \
        "emptied tag set was not deleted"

    # both gone from L1: next reads miss to a fresh origin generation, and must
    # not stall — tag purge clears each member's single-flight lock too (V-HANG).
    origin_before = origin.hits
    t0 = time.monotonic()
    _, nb1, h1 = fetch(ng.port, u1)
    _, nb2, h2 = fetch(ng.port, u2)
    elapsed = time.monotonic() - t0
    assert "x-cache" not in h1 and "x-cache" not in h2, \
        "tagged objects should be a MISS in L1 after purge"
    # Scaled by ASAN_TIME_SCALE (FLAKE-ASAN-TIMING-BAND): unscaled outside a
    # sanitizer run.
    budget = 2.0 * sanitizer_time_scale()
    assert elapsed < budget, \
        f"post-tag-purge cold misses stalled {elapsed:.1f}s (stale lock?, " \
        f"budget {budget:.1f}s)"
    assert origin.hits == origin_before + 2, "both reads should reach origin"
    assert nb1 != body1["body"] and nb2 != body2["body"], \
        "post-purge bodies should be fresh generations"


def test_l2_tag_purge_large(ng: Nginx, origin: Origin,
                            redis: RedisServer) -> None:
    """STAB-3 + PERF-1/2: a tag set with enough members that the enumeration
    spans multiple recv()s (>16 KiB), and whose purge drops every member across
    both tiers. Pre-PERF this fired ~2N fire-and-forget DEL connections at once
    and exhausted worker_connections; now the purge collects all keys into ONE
    pipelined UNLINK connection, so the whole set is deleted cleanly. Asserts
    both the framed member count (STAB-3) and full cross-tier deletion (PERF)."""
    # ⚠ The tag SADD is fire-and-forget, so the PRECEDING test's trailing
    # /l2t/p1 + /l2t/p2 cold misses (test_l2_tag_purge) can still have their
    # re-tagging SADDs in flight when we get here. DELeting once races them: a
    # straggler lands after the DEL and this test counts 351 instead of 350.
    # Drain to a stable empty state first -- DEL, then confirm it STAYS empty
    # across a settle window -- so the count below is only our own members.
    def _drained() -> bool:
        # Re-DEL each poll so a straggler that lands between our DEL and our
        # read is absorbed rather than merely detected, then require the set to
        # STAY empty across a settle window before we trust it.
        redis.cli("DEL", tag_key("blog"), tag_key("news"))
        time.sleep(0.25)
        return redis.cli("SCARD", tag_key("news")) == "0"

    assert wait_for(_drained, timeout=10.0), \
        (f"tag set 'news' never drained before priming; a previous test's "
         f"fire-and-forget SADD is still landing after 10s "
         f"(SCARD={redis.cli('SCARD', tag_key('news'))})")

    n = 350                                        # ~25 KiB of members
    # Serial prime loop: no single-flight/lock/burst/TTL oracle, so run it
    # against a zero-delay origin (suite baseline restored after the loop).
    with _no_origin_delay(origin):
        for i in range(n):
            s, _, _ = fetch(ng.port, f"/l2t/big-{i}")  # miss -> store + tag
            assert s == 200, f"prime /l2t/big-{i} status {s}"
    assert wait_for(lambda: redis.cli("SCARD", tag_key("news")) == str(n),
                    timeout=10.0), \
        f"expected {n} members in 'news', got {redis.cli('SCARD', tag_key('news'))}"

    s, b, _ = fetch(ng.port, "/_cache_l2?tag=news", method="POST")
    assert s == 200, f"large tag purge status {s}"
    # STAB-3: every multi-recv page was framed + parsed. >= n, not == n: the
    # SSCAN walk SREMs each page as it goes and so resizes the set under its own
    # cursor, and `purged` counts members VISITED, not distinct members.
    assert json.loads(b)["purged"] >= n, f"expected at least {n} purged, got {b}"
    # PERF-1/2: the pipelined UNLINK dropped every member, and the per-page SREM
    # emptied the set so Redis dropped the set key itself.
    assert wait_for(lambda: redis.cli("EXISTS", tag_key("news")) == "0",
                    timeout=10.0), "emptied tag set survived the large purge"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key("/l2t/big-0")) == "0"
                    and redis.cli("EXISTS", l2_key(f"/l2t/big-{n-1}")) == "0",
                    timeout=10.0), "purged members survived in L2"


# ---------------------------------------------------------------------------
# TODO-REDIS-PAGINATION: purge-by-tag is a paginated SSCAN cursor walk.
#
# The defect these replace: the walk was a single SMEMBERS, so a tag set whose
# reply exceeded the 128 KiB bounded-iteration cap failed the purge outright --
# 500, NOTHING deleted, and permanently so until the set shrank on its own. The
# tag was simply unpurgeable. test_l2_tag_purge_over_reply_cap_is_retryable
# pinned that failure as the best available behaviour at the time (PR #485
# closed the RSS reachability but not the unusability); it is replaced by
# test_l2_tag_purge_over_legacy_reply_cap_now_succeeds below, which asserts the
# same fixture now PURGES.
#
# All of these use the ctsscan: prefix in redis db 8 (see nginx_config.py), so
# they never disturb the ct:tag:* counts the tests above assert exact values on.
# ---------------------------------------------------------------------------

SSCAN_PREFIX = "ctsscan:"


def _sscan_tag_key(name: str) -> str:
    return f"{SSCAN_PREFIX}tag:{name}"


def _sscan_member(i: int) -> str:
    """A well-formed member: <prefix><64 hex>, the shape tag_purge_complete
    hex-decodes to reach L1 and the object's lock: key."""
    return f"{SSCAN_PREFIX}{i:064x}"


def _sscan_fill(redis: RedisServer, tag: str, n: int,
                start: int = 0) -> list[str]:
    """SADD n well-formed members into <prefix>tag:<tag> AND materialise each
    as a real L2 object key, in one pipeline on one socket (one redis-cli per
    member would be n process spawns, and these tests need thousands).

    The objects matter: the purge's claim is that it removes MEMBERS, and a
    test whose member keys never existed cannot tell a purge that deleted them
    from one that did nothing."""
    members = [_sscan_member(i) for i in range(start, start + n)]
    with socket.create_connection(("127.0.0.1", redis.port), 5) as s:
        s.settimeout(20)
        s.sendall(b"*2\r\n$6\r\nSELECT\r\n$1\r\n8\r\n")
        if not s.recv(4096).startswith(b"+OK"):
            raise RuntimeError("redis SELECT 8 failed")
        tkey = _sscan_tag_key(tag).encode()
        for base in range(0, n, 400):
            batch = members[base:base + 400]
            cmd = bytearray()
            nreplies = 0
            for m in batch:
                for args in ((b"SET", m.encode(), b"v", b"EX", b"300"),
                             (b"SADD", tkey, m.encode())):
                    cmd += b"*%d\r\n" % len(args)
                    for a in args:
                        cmd += b"$%d\r\n%s\r\n" % (len(a), a)
                    nreplies += 1
            s.sendall(cmd)
            buf = b""
            while buf.count(b"\r\n") < nreplies:
                chunk = s.recv(65536)
                if not chunk:
                    raise RuntimeError("redis closed mid-pipeline")
                buf += chunk
    return members


def _sscan_purge(ng: Nginx, loc: str, tag: str) -> tuple[int, dict]:
    s, b, _ = fetch(ng.port, f"{loc}?tag={tag}", method="POST")
    return s, json.loads(b)


def _sscan_db(redis: RedisServer, *args: str) -> str:
    return redis.cli("-n", "8", *args)


def test_l2_tag_purge_sscan_multipage_purges_every_member(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (a): a tag set spanning MANY SSCAN pages purges
    EVERY member, and the emptied tag key is deleted exactly once at the end.

    Two claims, and the first keeps the second from being vacuous:

      1. The walk really was multi-page. A single-page walk would satisfy every
         other assertion here while proving nothing about pagination, so the
         set is sized well past the COUNT 256 page hint and the reply size that
         used to be fatal.
      2. Every member object is gone from L2, the tag key itself is gone,
         and `purged` counts at least the member count (visited, not distinct).

    The negative control for the multi-page property is
    test_l2_tag_purge_sscan_page_cap_keeps_tag_key: capped at 2 pages the SAME
    fixture does NOT complete, which is only possible if the walk is paginated."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-multipage"
    n = 3000                                   # ~12 pages at COUNT 256
    members = _sscan_fill(redis, tag, n)
    assert _sscan_db(redis, "SCARD", _sscan_tag_key(tag)) == str(n), \
        "fixture did not land every member"

    s, body = _sscan_purge(ng, "/_cache_sscan", tag)
    assert s == 200, f"multi-page tag purge must succeed: {s} {body}"
    assert "l2" not in body, f"multi-page walk reported incomplete: {body}"
    # >= n, not == n: `purged` counts members VISITED, not distinct members
    # (module.h's contract and the README caveat). This walk SREMs each page as
    # it goes, so it resizes the set under its own cursor for ~12 consecutive
    # pages -- exactly the condition under which SSCAN may return a member on
    # two pages. Coverage of the whole set is the claim; the visit count is not.
    assert body["purged"] >= n, \
        f"expected at least {n} members purged across the paginated walk, got {body}"

    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "0",
        timeout=10.0), "emptied tag set survived a complete SSCAN walk"
    # Spot-check both ends and the middle rather than all 3000: the UNLINK is
    # pipelined per page, so a page that was skipped shows up as a survivor
    # wherever it happened to fall.
    for probe in (members[0], members[n // 2], members[-1]):
        assert wait_for(lambda p=probe: _sscan_db(redis, "EXISTS", p) == "0",
                        timeout=10.0), \
            f"member {probe} survived the paginated purge"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_reports_incomplete_when_backend_is_down(
        ng: Nginx, redis: RedisServer) -> None:
    """mem_058c6ab1eff44d89b7425ac24c68e77c: the by-tag (SSCAN) mirror of
    test_all_purge_reports_l2_unavailable_when_backend_is_down above -- same
    /_cache_scandown fault (the registry's redis_dead offset is reserved and
    never bound, so the connect is refused before any page is read), applied
    to /_cache_sscandown instead.

    A tag walk that read no page is "L2 down": the reply is 503 and says
    "l2":"unavailable", as on ?all=1. A walk that read a page and then stopped
    is 500 "incomplete"; see
    test_l2_tag_purge_sscan_first_page_unlink_failure_is_incomplete.

    Two claims, and the first keeps the second from being vacuous:

      1. NEGATIVE CONTROL -- the SAME request shape (?tag=) against a LIVE L2
         (/_cache_sscan) answers 200 with no "l2" key. An endpoint that
         reported unavailable unconditionally would satisfy claim 2 while
         breaking every healthy tag purge.
      2. Against the dead backend the reply is 503 AND carries
         "l2":"unavailable". Asserting only "not 200" would pass on any
         unrelated error path (a 404 from a misspelled location, the 400
         validation replies admin_purge_tag sends for other failures), so both
         status and field are pinned.

    "purged" must still be present in the failure body AND be exactly 0: it is
    the walk's own visited-count accounting, and the connect is refused before
    the first SSCAN page, so any other count means the counter advanced for a
    page that was never read. `type(...) is int` rather than isinstance, since
    isinstance(True, int) is also true."""
    # 1. control: identical request shape, live backend
    _sscan_db(redis, "FLUSHDB")
    ctrl_tag = "sscandown-ctrl"
    _sscan_fill(redis, ctrl_tag, 5)
    s_ok, ok = _sscan_purge(ng, "/_cache_sscan", ctrl_tag)
    assert s_ok == 200, f"control tag purge against a LIVE L2 failed: {s_ok} {ok}"
    assert "l2" not in ok, f"control tag purge reported an L2 problem: {ok}"
    _sscan_db(redis, "FLUSHDB")

    # 2. the claim: L2 down, nothing walked
    s, down = _sscan_purge(ng, "/_cache_sscandown", "sscandown-claim")
    assert s == 503, \
        f"tag purge with L2 down must not report success: {s} {down}"
    assert down.get("l2") == "unavailable" and down.get("complete") is False \
        and "error" in down, \
        f"tag purge with L2 down did not disclose the L2 state: {down}"
    assert type(down.get("purged")) is int and down["purged"] == 0, \
        (f"the connect is refused before the first SSCAN page, so the failed "
         f"walk must report EXACTLY 0 purged -- any other count means the "
         f"counter advanced for a page that was never read: {down}")


def test_l2_tag_purge_over_legacy_reply_cap_now_succeeds(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (b) -- THE REGRESSION THIS ITEM EXISTS FOR.

    This is the exact fixture shape that used to be unpurgeable: 2200 members of
    72 bytes each is a ~160 KiB SMEMBERS reply, past the 128 KiB
    MAX_ITER_REPLY iteration cap. The old behaviour (pinned until now by
    test_l2_tag_purge_over_reply_cap_is_retryable) was 500,
    {"purged":0,"l2":"incomplete"}, nothing deleted, FOREVER -- the operator had
    no way to purge that tag at all short of waiting for it to shrink.

    SSCAN bounds each REPLY rather than the set, so the same fixture now purges.
    The assertion is deliberately the INVERSE of the test it replaces: 200, a
    full purged count, and the index and objects GONE rather than retained.

    Concurrency is kept from the replaced test (eight modest concurrent purges)
    -- it covers multiplication of the parked request shape, and it is a real
    regression surface for a walk that now holds a connection across many round
    trips rather than one."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-over-legacy-cap"
    n = 2200                                   # ~160 KiB as one SMEMBERS reply
    members = _sscan_fill(redis, tag, n)
    assert _sscan_db(redis, "SCARD", _sscan_tag_key(tag)) == str(n), \
        "over-legacy-cap fixture did not land every member"

    def purge(_: int) -> tuple[int, str]:
        status, body, _h = fetch(
            ng.port, f"/_cache_sscan?tag={tag}", method="POST")
        return status, body

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        replies = list(ex.map(purge, range(8)))

    assert all(status == 200 for status, _ in replies), \
        f"a tag past the legacy 128 KiB reply cap must now PURGE, not 500: {replies}"
    assert all("l2" not in json.loads(body) for _, body in replies), \
        f"paginated walk still reported an L2 problem: {replies}"
    # The eight walks CONSUME the set concurrently: each page a walk visits is
    # UNLINKed and SREMed before the next walk reaches it, so the members are
    # partitioned across the eight rather than enumerated whole by a winner.
    # No single reply is therefore guaranteed to reach n -- an observed run
    # reported a maximum of 1944 for a 2200-member set, with the eight summing
    # to 12103.
    #
    # `purged` counts members VISITED rather than distinct (SSCAN may return
    # the same member on more than one page when the set is resized mid-walk,
    # which eight concurrent walks provoke -- see the module.h contract and
    # the README caveat), so the sum can only be a floor, not a coverage
    # proof: a run that double-counted heavily would still pass it without
    # having enumerated the set. Its slack is wide by design and it exists
    # only to reject a near-total failure to enumerate. What actually proves
    # nothing was stranded is the tag key
    # EXISTS check below and the per-member object-deletion probes via batched
    # Redis EXISTS calls: we verify EVERY member in chunked batches to avoid
    # 2200 individual round-trips while catching any stranded objects.
    assert sum(json.loads(body)["purged"] for _, body in replies) >= n, \
        f"the eight purges did not cover the over-cap set between them: {replies}"

    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "0",
        timeout=10.0), \
        "the tag index survived: an over-cap tag is still unpurgeable"

    # Batched because `_sscan_db` spawns a redis-cli SUBPROCESS per call: 2200
    # single-key EXISTS calls would cost seconds per poll and could exhaust the
    # deadline before the async deletions settle. On failure, report a bounded
    # sample of survivors for debugging.
    batch_size = 200
    def check_all_members_deleted() -> bool:
        for i in range(0, len(members), batch_size):
            batch = members[i:i + batch_size]
            # Redis EXISTS is variadic and returns count of existing keys
            count = int(_sscan_db(redis, "EXISTS", *batch))
            if count > 0:
                return False
        return True

    def get_survivor_sample(limit: int = 10) -> list[str]:
        # Scan ALL members in batches, not a prefix: a stranded member is as
        # likely to sit at index 1900 as at index 3, and a prefix-only scan
        # would report "Survivors: []" on precisely the failure this message
        # exists to diagnose. Only the reported list is bounded.
        survivors: list[str] = []
        for i in range(0, len(members), batch_size):
            batch = members[i:i + batch_size]
            if int(_sscan_db(redis, "EXISTS", *batch)) == 0:
                continue
            for m in batch:
                if _sscan_db(redis, "EXISTS", m) == "1":
                    survivors.append(m)
                    if len(survivors) >= limit:
                        return survivors
        return survivors

    assert wait_for(check_all_members_deleted, timeout=10.0), \
        f"some members survived: the over-cap purge did not delete all objects. Survivors: {get_survivor_sample()}"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_page_cap_keeps_tag_key(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (c): a walk abandoned at the page cap must keep the
    tag key and report the purge INCOMPLETE -- never a clean success.

    Retaining the key is the load-bearing half: it is what makes the purge
    retryable and keeps every unvisited member discoverable. Deleting it over a
    partial walk would silently strand the survivors, unpurgeable by tag
    forever, which is a worse defect than the one this item fixed.

    Two claims, first keeping the second honest:

      1. NEGATIVE CONTROL -- a set that fits inside the 2-page cap completes
         normally at the SAME endpoint (200, no "l2" key, tag key deleted). A
         cap that fired on every purge would satisfy claim 2 while destroying
         the feature.
      2. Past the cap: 500, "l2":"incomplete", the tag key STILL EXISTS, and
         members still exist behind the cursor.

    The reported `purged` is also asserted to be NON-ZERO and to under-count the
    set. That is the contract change TODO-REDIS-PAGINATION forced: the old
    all-or-nothing SMEMBERS purge could honestly say "purged":0 on a failure,
    but the paginated walk really has deleted the pages it got through, so
    reporting 0 would be a lie about the state of the cache."""
    _sscan_db(redis, "FLUSHDB")

    # 1. under the cap -> ordinary completion
    ok_tag = "sscan-cap-ok"
    _sscan_fill(redis, ok_tag, 5)
    s, ok = _sscan_purge(ng, "/_cache_sscancap", ok_tag)
    assert s == 200, f"a walk inside the cap must complete: {s} {ok}"
    assert "l2" not in ok, f"cap fired on a one-page walk: {ok}"
    assert ok["purged"] == 5, f"in-cap walk miscounted: {ok}"
    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(ok_tag)) == "0"), \
        "a COMPLETE walk must still delete the emptied tag key"

    # 2. past the cap -> abandoned
    tag = "sscan-cap-over"
    n = 3000
    _sscan_fill(redis, tag, n)
    s, over = _sscan_purge(ng, "/_cache_sscancap", tag)
    assert s == 500, f"an abandoned tag purge must not report success: {s} {over}"
    assert over.get("l2") == "incomplete", \
        f"abandoned tag purge did not disclose the incomplete walk: {over}"

    # THE assertion this test exists for.
    assert _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "1", \
        ("an abandoned walk DELETED the tag index: every member behind the "
         "cursor is now unpurgeable by tag")
    assert int(_sscan_db(redis, "SCARD", _sscan_tag_key(tag))) > 0, \
        "abandoned walk emptied the tag set it was supposed to retain"

    # Honest partial count: > 0 because two pages really were dropped, < n
    # because the walk stopped.
    # 0 <= , like the deadline test next door: COUNT is a hint over hash
    # BUCKETS, not members, so nothing promises a two-page scan of ~512 buckets
    # contains any member at all. The docstring's real claim -- the report must
    # not lie about deleted pages -- is carried by `< n` plus the retry loop
    # below, which proves each attempt shrinks the set.
    assert 0 <= over["purged"] < n, \
        (f"an abandoned paginated purge must report the members it ACTUALLY "
         f"dropped, not 0 and not the whole set: {over}")

    # Retaining the tag key is only worth anything if a RETRY makes progress.
    # Proving the key survives is not enough: if the walk deleted members from
    # L2 but left them in the tag SET, every retry would re-walk the same
    # members, hit the same 2-page cap and never finish -- the tag would be
    # just as unpurgeable as it was before this change, only with a different
    # failure mode. So drive the retry loop to completion and pin both that
    # each attempt SHRINKS the set and that the purge eventually succeeds.
    # The per-page SREM is fire-and-forget on a separate connection: the walk
    # emits its HTTP reply as soon as the last page callback returns, which can
    # precede the SREM actually reaching Redis. Poll rather than read once, or
    # the assertion races the write and accuses the feature of the exact defect
    # it does not have.
    tkey = _sscan_tag_key(tag)
    assert wait_for(lambda: int(_sscan_db(redis, "SCARD", tkey)) < n,
                    timeout=10.0), \
        (f"the abandoned walk removed nothing from the tag set: "
         f"{_sscan_db(redis, 'SCARD', tkey)}/{n}")
    remaining = int(_sscan_db(redis, "SCARD", tkey))

    attempts = 0
    while True:
        attempts += 1
        assert attempts <= 40, \
            (f"retrying a page-capped purge never converged: still "
             f"{remaining} members after {attempts} attempts")
        st, body = _sscan_purge(ng, "/_cache_sscancap", tag)
        if st == 200:
            assert "l2" not in body, f"completing retry reported incomplete: {body}"
            break
        assert st == 500 and body.get("l2") == "incomplete", \
            f"unexpected retry outcome: {st} {body}"
        # Same fire-and-forget race as the first SCARD above. `remaining` is
        # bound as a default so the lambda reads this iteration's value, not
        # whatever the loop variable holds when the predicate finally runs.
        assert wait_for(lambda prev=remaining:
                            int(_sscan_db(redis, "SCARD", tkey)) < prev,
                        timeout=10.0), \
            (f"a retry made NO progress ({_sscan_db(redis, 'SCARD', tkey)} "
             f"members before and after): the capped walk re-visits the same "
             f"members forever and the tag is permanently unpurgeable")
        remaining = int(_sscan_db(redis, "SCARD", tkey))

    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "0",
        timeout=10.0), \
        "the retry that finally COMPLETED did not delete the emptied tag key"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_deadline_keeps_tag_key(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (d): the wall-clock ceiling bounds the SSCAN walk
    too, with the same retain-the-key contract as the page cap.

    The page cap bounds MEMORY; it does not bound TIME -- each page's read
    re-arms redis_timeout, so a backend that always hands back a non-zero cursor
    just under that timeout could park a tag purge for up to SCAN_MAX_PAGES
    pages. The SCAN walk already carried this ceiling; carrying it into the
    SSCAN walk is not optional, because an unbounded SSCAN walk is the same
    non-termination bug.

      1. NEGATIVE CONTROL -- /_cache_sscandeadlineoff (deadline disabled, SAME
         40ms per-page hold) completes normally. Sharing the hold is what makes
         this a control for the DEADLINE rather than for the hold.
      2. /_cache_sscandeadline (5ms deadline, 40ms hold) abandons the walk,
         reports incomplete, and KEEPS the tag key.

    ⚠ The hold, not a tiny deadline, is what makes this deterministic: the
    cursor==0 completion return sits BEFORE the deadline check, so a walk that
    reaches the end of the set never evaluates the deadline. See the SCAN
    equivalent (test_scan_walk_deadline_reports_incomplete) for the full
    reasoning -- do NOT "fix" a recurrence by widening the deadline, that
    disables the oracle. The knob to move is the hold."""
    _sscan_db(redis, "FLUSHDB")

    # 1. negative control: deadline disabled, still crosses a held boundary.
    # Small on purpose -- the hold blocks the worker inside the read handler
    # while the 2s read timer runs.
    ctrl_tag = "sscan-dl-ctrl"
    _sscan_fill(redis, ctrl_tag, 400)
    s_off, off = _sscan_purge(ng, "/_cache_sscandeadlineoff", ctrl_tag)
    assert s_off == 200, \
        f"deadline=0 must not abort a normal tag walk: {s_off} {off}"
    assert "l2" not in off, \
        f"disabled deadline still reported an L2 problem: {off}"
    _sscan_db(redis, "FLUSHDB")

    # 2. the claim
    tag = "sscan-dl-over"
    n = 3000
    _sscan_fill(redis, tag, n)
    s, over = _sscan_purge(ng, "/_cache_sscandeadline", tag)
    assert s == 500, \
        f"a deadline-abandoned tag purge must not report success: {s} {over}"
    assert over.get("l2") == "incomplete", \
        f"deadline abort did not disclose the incomplete walk: {over}"
    assert _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "1", \
        "a deadline-abandoned walk deleted the tag index it must retain"
    assert 0 <= over["purged"] < n, \
        f"deadline-abandoned purge over-reported: {over}"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_unlink_reply_failure_keeps_tag(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-UNLINK-REPLY-WINDOW: a per-page UNLINK that LAUNCHES and is then
    ANSWERED WITH A FAILURE must not have its members SREMed, and the purge must
    report INCOMPLETE.

    Before this change the per-page SREM was gated only on the UNLINK having
    been LAUNCHED. The UNLINK was fire-and-forget, so a delete that left the box
    and then failed at Redis still let the SREM strip the only pointer to a live
    L2 object: the object stayed resident and serving until its own TTL,
    unreachable by every later purge of that tag, behind an HTTP reply that said
    the purge succeeded. The fix AWAITS the reply and folds a failed one into
    the walk's INCOMPLETE outcome.

    The observable that discriminates the fix from its absence is the STRANDING,
    not the status code, so this asserts all three halves of it:

      1. the objects are STILL IN L2 (the failed UNLINK deleted nothing) -- this
         is what makes the tag pointer load-bearing rather than redundant;
      2. the tag set STILL CONTAINS them, i.e. the SREM did NOT run. This is the
         assertion the change exists for and the one that goes red when the
         gating is reverted: unpatched, the SREM proceeds, the set empties, and
         the objects in (1) become unreachable by tag forever;
      3. the reply says "l2":"incomplete" with a 500, so the operator is not
         told a failed purge succeeded.

    A NEGATIVE CONTROL runs the identical body against /_cache_sscan, where the
    UNLINK really succeeds: there the objects are gone, the set empties and the
    reply is a clean 200. Without it every assertion here would also pass on a
    build that simply never purged anything."""
    _sscan_db(redis, "FLUSHDB")

    # --- control: the same walk with a WORKING UNLINK completes cleanly ---
    ok_tag = "sscan-unlink-ok"
    ok_members = _sscan_fill(redis, ok_tag, 6)
    s, ok = _sscan_purge(ng, "/_cache_sscan", ok_tag)
    assert s == 200, f"a purge whose UNLINK succeeds must complete: {s} {ok}"
    assert "l2" not in ok, f"a successful purge reported incomplete: {ok}"
    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(ok_tag)) == "0"), \
        "a COMPLETE walk must empty and retire the tag key"
    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", ok_members[0]) == "0"), \
        ("the control purge did not actually delete its L2 objects -- every "
         "assertion below would then pass vacuously")

    # --- the case under test: the UNLINK is answered with -ERR ---
    tag = "sscan-unlink-fail"
    n = 6
    members = _sscan_fill(redis, tag, n)
    tkey = _sscan_tag_key(tag)
    assert _sscan_db(redis, "SCARD", tkey) == str(n), "fixture did not load"

    s, body = _sscan_purge(ng, "/_cache_sscanunlinkfail", tag)

    # 3. the purge must not claim success.
    assert s == 500, \
        (f"a purge whose per-page UNLINK was REFUSED by the server reported "
         f"success: {s} {body}")
    assert body.get("l2") == "incomplete", \
        (f"a failed per-page delete was not folded into the walk's INCOMPLETE "
         f"outcome: {body}")

    # 1. the objects are still in L2 -- the failed UNLINK deleted nothing, so
    #    the tag pointer is the ONLY way back to them.
    alive = [m for m in members if _sscan_db(redis, "EXISTS", m) == "1"]
    assert len(alive) == n, \
        (f"the refused UNLINK deleted {n - len(alive)} objects anyway; the "
         f"fault injection is not producing a FAILED delete and this test "
         f"cannot discriminate the fix")

    # 2. THE assertion this test exists for. Poll rather than read once: the
    #    unpatched build's SREM is fire-and-forget on a separate connection and
    #    can land AFTER the HTTP reply, so a single immediate read could see the
    #    set still full and call a stranding build correct.
    sremmed = wait_for(
        lambda: int(_sscan_db(redis, "SCARD", tkey)) < n, timeout=5.0)
    assert not sremmed, \
        (f"the page's members were SREMed even though their UNLINK was "
         f"REFUSED: {_sscan_db(redis, 'SCARD', tkey)}/{n} left in the tag set. "
         f"Those {n} objects are still resident in L2 and are now unreachable "
         f"by every later purge of this tag -- stranded until their own TTL.")
    assert _sscan_db(redis, "EXISTS", tkey) == "1", \
        "the tag key was retired over a purge that deleted nothing"

    # And the retained pointer is worth something: re-purging through the
    # HEALTHY endpoint now converges, which is the operator's way out.
    s2, body2 = _sscan_purge(ng, "/_cache_sscan", tag)
    assert s2 == 200, f"the retry through a healthy UNLINK failed: {s2} {body2}"
    assert wait_for(lambda: _sscan_db(redis, "EXISTS", tkey) == "0"), \
        "the retry completed but left the tag key behind"
    assert wait_for(lambda: _sscan_db(redis, "EXISTS", members[0]) == "0"), \
        "the retry reported success without deleting the objects"

    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_first_page_unlink_failure_is_incomplete(
        ng: Nginx, redis: RedisServer) -> None:
    """The first page of a longer set is read, then its UNLINK is refused. The
    reply is 500 "incomplete": 503 "unavailable" is only for a walk that read
    nothing, which the dead backend shows here as the control."""
    _sscan_db(redis, "FLUSHDB")
    s, down = _sscan_purge(ng, "/_cache_sscandown", "sscan-first-page")
    assert s == 503 and down.get("l2") == "unavailable", \
        f"control: a walk that read nothing must be 503 unavailable: {s} {down}"

    tag = "sscan-first-page"
    n = 1500
    _sscan_fill(redis, tag, n)
    tkey = _sscan_tag_key(tag)
    s, body = _sscan_purge(ng, "/_cache_sscanunlinkfail", tag)
    assert s == 500 and body.get("l2") == "incomplete", \
        f"a walk that read its first page must be 500 incomplete: {s} {body}"
    assert body.get("complete") is False \
        and body.get("error") == "purge incomplete", body
    assert body["purged"] < n, \
        f"the walk went past the refused page, this is not page one: {body}"
    assert _sscan_db(redis, "SCARD", tkey) == str(n), \
        "members of the refused page left the tag set"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_unlink_failure_on_a_later_page(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-UNLINK-REPLY-WINDOW, multi-page: an EARLY page whose UNLINK succeeds
    must resume the walk and advance it to the next page; a LATER page whose
    UNLINK is refused must still abandon, keeping its own members in the tag.

    The single-page sibling above cannot reach the code this pins. A six-member
    tag comes back on ONE SSCAN page with cursor "0", so its suspension resolves
    straight into the walk's completion -- resume_cursor is never written and
    never read, and sscan_advance is never entered from the resume. That is the
    most delicate transition in the change (the cursor for the next page points
    into a reply buffer the rotation frees, so it has to survive the suspension
    in the op's own inline copy) and it needs a walk that actually continues.

    So: ~3000 members over ~12 SSCAN pages, with the sixth awaited UNLINK
    refused. Pages 1-5 succeed, each one suspending, resuming and advancing;
    page 6 fails. Six rather than two so the visited-member count separates the
    two behaviours by whole pages rather than by a member or two.

      1. Progress proves the resume->advance path ran: the tag set SHRANK, which
         is only possible if a suspended page resumed, SREMed and then issued a
         further SSCAN. A build that failed to advance would abandon at page 1
         and remove nothing.
      2. The walk stops there rather than running to completion: the set is NOT
         empty and the tag key survives, so page 6's members -- still resident
         in L2, since their UNLINK was refused -- are still reachable by tag.
      3. The reply is 500 / "l2":"incomplete", not a 200 over a partial purge.
      4. Re-purging through the healthy endpoint converges, which is what makes
         the retained pointer worth keeping."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-unlink-fail-late"
    n = 3000                                   # ~12 pages at COUNT 256
    members = _sscan_fill(redis, tag, n)
    tkey = _sscan_tag_key(tag)
    assert _sscan_db(redis, "SCARD", tkey) == str(n), "fixture did not load"

    s, body = _sscan_purge(ng, "/_cache_sscanunlinkfail6", tag)

    # 3. the purge must not claim success.
    assert s == 500, \
        (f"a purge whose sixth page UNLINK was REFUSED reported success: "
         f"{s} {body}")
    assert body.get("l2") == "incomplete", \
        f"a failed later page was not folded into the walk's outcome: {body}"

    # 1. THE assertion this variant exists for. `purged` counts members VISITED
    #    across the walk, so it is the direct readout of how many pages the walk
    #    actually got through. The fault is armed at the SIXTH awaited delete,
    #    so a walk that resumes and advances correctly visits six pages before
    #    stopping; one that finishes at its first resume instead of advancing
    #    reports a single page. At COUNT 256 the two are far apart, and the
    #    comparison is what makes this test discriminate the resume ->
    #    sscan_advance transition rather than merely observing that something
    #    was purged.
    #
    #    Compared against a strict lower bound rather than an exact figure:
    #    SSCAN's COUNT is a hint over hash BUCKETS, so page sizes vary and only
    #    the "more than one page's worth" claim is guaranteed.
    assert body["purged"] > 1000, \
        (f"the walk visited only {body['purged']} members -- about one SSCAN "
         f"page. The successful early pages never resumed into sscan_advance, "
         f"so the walk finished at page 1 instead of continuing to the page "
         f"whose UNLINK was refused.")

    #    ...and the members it visited really left the tag set, which needs the
    #    resumed page's SREM to have run.
    assert wait_for(lambda: int(_sscan_db(redis, "SCARD", tkey)) < n,
                    timeout=10.0), \
        (f"the walk removed NOTHING ({_sscan_db(redis, 'SCARD', tkey)}/{n}): "
         f"the successful early pages never resumed into sscan_advance, so the "
         f"walk never got past page 1")
    remaining = int(_sscan_db(redis, "SCARD", tkey))

    # 2. ...but it stopped at the refused page rather than completing.
    assert remaining > 0, \
        ("the walk ran to completion despite a REFUSED page UNLINK: the "
         "members of that page are still in L2 and are now unreachable by tag")
    assert _sscan_db(redis, "EXISTS", tkey) == "1", \
        "the tag key was retired over a walk that did not complete"

    # The refused page's objects really are still resident -- that is what
    # makes retaining their tag membership load-bearing rather than tidy.
    # One EXISTS over every key, not one per key: _sscan_db spawns a redis-cli
    # SUBPROCESS per call, so the per-member loop this replaced started ~3000 of
    # them. EXISTS is variadic and returns the count of keys that exist, which
    # is exactly the number this asserts on. The 3000-key argv is ~219KB, well
    # under the ~2MB limit.
    alive_count = int(_sscan_db(redis, "EXISTS", *members))
    assert alive_count >= remaining, \
        (f"only {alive_count} objects survive but {remaining} members are "
         f"still listed: the tag set points at objects that are already gone")

    # 4. the retained pointer converges through a healthy UNLINK.
    attempts = 0
    while True:
        attempts += 1
        assert attempts <= 40, \
            f"retrying past a refused page never converged: {remaining} left"
        st, rbody = _sscan_purge(ng, "/_cache_sscan", tag)
        if st == 200:
            assert "l2" not in rbody, f"completing retry reported incomplete: {rbody}"
            break
        assert st == 500 and rbody.get("l2") == "incomplete", \
            f"unexpected retry outcome: {st} {rbody}"
        assert wait_for(lambda prev=remaining:
                            int(_sscan_db(redis, "SCARD", tkey)) < prev,
                        timeout=10.0), \
            f"a retry made no progress: {_sscan_db(redis, 'SCARD', tkey)} left"
        remaining = int(_sscan_db(redis, "SCARD", tkey))

    assert wait_for(lambda: _sscan_db(redis, "EXISTS", tkey) == "0",
                    timeout=10.0), \
        "the retry that COMPLETED did not delete the emptied tag key"
    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_suspension_disarms_the_read_timer(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-UNLINK-REPLY-WINDOW: the SSCAN connection's read timer must be
    DISARMED while the walk is suspended awaiting a page's UNLINK reply.

    The write handler arms ngx_add_timer(c->read, redis_timeout) as soon as it
    finishes sending a page. Awaiting the UNLINK parks the walk for however long
    the DELETE takes, which is unrelated to how long the SSCAN connection takes
    to answer -- so a timer left armed across the park fires on its own
    schedule, re-enters read_sscan with rev->timedout, and walk_finish then
    destroys op->pool (the op lives in it) and finalizes the parked request
    (freeing the tagpurge state). The UNLINK is on a SEPARATE connection and is
    still in flight holding both: its completion reads a freed op and a freed
    tp, double-frees the page pool, and may finalize the request a second time.

    The fixture makes that ordering deterministic rather than a race: the
    endpoint's redis_timeout is 300ms and the awaited UNLINK is held 900ms
    before it is even launched, so the read timer would expire three times over
    during the park. The UNLINK itself SUCCEEDS, so the only variable under test
    is the timer -- a purge that completes cleanly here can only have disarmed
    it.

    ⚠ WHAT THIS PINS, AND WHAT IT DOES NOT. This is a REGRESSION test, not a
    reproducer: it holds that a walk parked far past its read timeout still
    completes cleanly, so an edit that reintroduced the hazard in a form the
    loop could observe would break it. It does NOT go red against the
    un-disarmed code today. The only fault hook available here is ngx_msleep,
    as used by every other *_hold_ms knob, and that blocks the whole worker --
    so the event loop cannot deliver the pending read timeout while the hold is
    running, which is precisely the ordering the bug needs (the loop must RUN
    while the walk is parked). Producing that deterministically would need a
    slow or stalled Redis on the UNLINK connection specifically, which this
    harness has no fixture for.

    The armed state itself WAS confirmed directly, which is what justifies the
    disarm: instrumenting the suspension point on the un-disarmed build logs
    `timer_set=1 active=1` at every park, i.e. the read timer and read event
    really do survive into the suspension.

    Run this under the ASan/UBSan build too: the symptom is a use-after-free,
    and a plain build can read freed pool memory that still holds plausible
    bytes and report a pass over a corrupt heap."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-unlink-hold"
    n = 700                                    # ~3 pages at COUNT 256
    members = _sscan_fill(redis, tag, n)
    tkey = _sscan_tag_key(tag)
    assert _sscan_db(redis, "SCARD", tkey) == str(n), "fixture did not load"

    # Each page is parked ~900ms against a 300ms read timeout.
    s, body = _sscan_purge(ng, "/_cache_sscanunlinkhold", tag)

    assert s == 200, \
        (f"a purge whose pages were held past the SSCAN read timeout did not "
         f"complete: {s} {body}. The suspension left the read timer armed, so "
         f"the timeout tore the walk down while its UNLINK was still in "
         f"flight -- the use-after-free this disarm exists to prevent.")
    assert "l2" not in body, \
        f"the held purge reported an incomplete walk: {body}"
    # >= n, not == n. `purged` counts member VISITS, not distinct members, and
    # SSCAN may return a member more than once when the set changes during the
    # cursor walk -- so an exact match makes this timer test fail on a
    # duplicate that is protocol-legal and unrelated to what it measures. The
    # claim that matters is that every member was reached at least once.
    assert body["purged"] >= n, \
        f"the held purge visited {body['purged']} of {n} members: {body}"

    # It really purged, rather than completing by doing nothing. The objects
    # are the honest oracle here: their UNLINK is the AWAITED op, so by the time
    # the walk reports complete every one of them has been acknowledged deleted.
    # The tag SET is deliberately not asserted on -- its SREM is
    # fire-and-forget on a separate connection, and with every page's delete
    # held 900ms the last one can still be in flight when the reply lands, which
    # would make this test flaky about something it is not testing.
    assert wait_for(lambda: _sscan_db(redis, "EXISTS", members[0]) == "0",
                    timeout=30.0), \
        "the walk reported success without deleting its L2 objects"
    assert wait_for(lambda: _sscan_db(redis, "EXISTS", members[-1]) == "0",
                    timeout=30.0), \
        ("the walk reported success but the LAST page's objects survive: it "
         "did not really reach the end of the set")

    _sscan_db(redis, "FLUSHDB")


def test_l2_tag_purge_sscan_empty_set(ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (e): purging a tag that does not exist is a clean,
    complete, zero-member success -- not an error and not an incomplete walk.

    SSCAN over a missing key returns cursor "0" with an empty member array on
    the first page, so this exercises the walk's completion path with zero
    pages of members. Worth pinning: a reader that treated "no members" as a
    parse failure, or that only set scan_status on a page that HAD members,
    would turn every no-op purge into a 500."""
    _sscan_db(redis, "FLUSHDB")
    s, body = _sscan_purge(ng, "/_cache_sscan", "sscan-nonexistent")
    assert s == 200, f"purging an absent tag must succeed: {s} {body}"
    assert body["purged"] == 0, f"absent tag purged something: {body}"
    assert "l2" not in body, \
        f"an empty set is a COMPLETE walk, not an incomplete one: {body}"


def test_l2_tag_purge_sscan_malformed_member_is_skipped(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (f): a member that is not <prefix><64 hex> must be
    dropped from L2 but must NOT be hex-decoded -- and must not take the walk
    down with it.

    The tag set is just a Redis set: anything can be SADDed into it, by a
    corrupted write, a different module version, or an operator. The completion
    guards the L1/lock work with `len == plen + 64` and a hex-decode check; this
    pins that a short member, an over-long one, a right-length-but-not-hex one
    and an empty one all leave the purge standing and let the WELL-FORMED
    members in the same set still be purged.

    The well-formed members are the oracle. A purge that crashed, 500'd, or
    bailed at the first malformed member would leave them behind -- so asserting
    they are gone is what proves the malformed ones were SKIPPED rather than
    fatal."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-malformed"
    tkey = _sscan_tag_key(tag)

    good = _sscan_fill(redis, tag, 4)
    bad = [
        f"{SSCAN_PREFIX}short",                       # far too short
        f"{SSCAN_PREFIX}{'z' * 64}",                  # right length, not hex
        f"{SSCAN_PREFIX}{'0' * 63}",                  # one hex nibble short
        f"{SSCAN_PREFIX}{'0' * 65}",                  # one too long
        "",                                           # empty member
    ]
    _sscan_db(redis, "SADD", tkey, *bad)
    assert _sscan_db(redis, "SCARD", tkey) == str(len(good) + len(bad)), \
        "malformed fixture did not land"

    s, body = _sscan_purge(ng, "/_cache_sscan", tag)
    assert s == 200, \
        f"a malformed member must not fail the whole purge: {s} {body}"
    assert "l2" not in body, f"malformed member aborted the walk: {body}"

    # The oracle: the well-formed members were still purged.
    for probe in good:
        assert wait_for(lambda p=probe: _sscan_db(redis, "EXISTS", p) == "0",
                        timeout=10.0), \
            (f"well-formed member {probe} survived a purge that also saw "
             f"malformed members -- the bad member aborted the page")
    assert wait_for(lambda: _sscan_db(redis, "EXISTS", tkey) == "0",
                    timeout=10.0), \
        "a complete walk over a set containing malformed members must still "\
        "delete the emptied tag key"


def test_l2_tag_purge_sscan_duplicate_member_is_idempotent(
        ng: Nginx, redis: RedisServer) -> None:
    """TODO-REDIS-PAGINATION (g): the per-page purge must be IDEMPOTENT.

    SSCAN's weaker guarantee (the accepted cost of option A) is that a member
    may be returned MORE THAN ONCE when the set is rehashed mid-walk, so the
    same object key can be dropped on two different pages. That must be
    harmless: purge_key on an absent L1 slot and UNLINK on an absent L2 key are
    both no-ops.

    A Redis set cannot hold a literal duplicate, so the duplicate delivery is
    reproduced the only honest way available from outside: purge the SAME tag
    fixture TWICE. The second purge re-walks members the first already dropped,
    which is exactly the per-member state a duplicated page delivery produces --
    the object key gone, the lock key gone, the L1 slot empty. If dropping an
    already-dropped member were not a no-op, the second purge is where it would
    surface (a 500, a crash, or a wedged walk).

    Also pins the documented counting contract: `purged` counts members
    VISITED, not distinct members: the members are re-SADDed before the second
    purge so it re-visits them and reports the full count again, rather than
    scanning a missing set and proving only the empty-set path."""
    _sscan_db(redis, "FLUSHDB")
    tag = "sscan-dup"
    members = _sscan_fill(redis, tag, 300)

    s1, first = _sscan_purge(ng, "/_cache_sscan", tag)
    # >= for the same visited-not-distinct reason as the multi-page test above.
    assert s1 == 200 and first["purged"] >= 300, \
        f"first purge did not clear the fixture: {s1} {first}"
    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "0",
        timeout=10.0), "first purge left the tag key"

    # Re-SADD the SAME member names WITHOUT recreating their object keys. This
    # is the state a duplicated SSCAN page delivery produces: the walk hands the
    # callback a member whose object key, lock key and L1 slot are already gone.
    # Without this re-insert the second purge would scan a MISSING set and prove
    # only the empty-set path -- it would never re-visit a member at all.
    _sscan_db(redis, "SADD", _sscan_tag_key(tag), *members)
    assert _sscan_db(redis, "SCARD", _sscan_tag_key(tag)) == str(len(members)), \
        "duplicate-delivery fixture did not re-land its members"

    s2, second = _sscan_purge(ng, "/_cache_sscan", tag)
    assert s2 == 200, \
        f"re-dropping already-dropped members must be a clean no-op: {s2} {second}"
    assert "l2" not in second, f"re-purge reported an incomplete walk: {second}"
    # It really re-VISITED them -- this is what makes the idempotency claim
    # non-vacuous. A count of 0 here would mean the walk saw nothing.
    # >= still fails on 0, which is the outcome that would make the idempotency
    # claim vacuous, so the assertion keeps its teeth.
    assert second["purged"] >= len(members), \
        (f"the second purge did not re-visit the re-added members, so nothing "
         f"was re-dropped and idempotency is untested: {second}")

    # Poll, like every other member-existence check here: the per-page UNLINK is
    # fire-and-forget on its own connection, so the HTTP reply can beat it to
    # Redis. The tag-key wait below only proves the SREMs landed, not the object
    # UNLINKs, so a bare read here reds on a loaded or ASan runner.
    for probe in (members[0], members[-1]):
        assert wait_for(lambda p=probe: _sscan_db(redis, "EXISTS", p) == "0",
                        timeout=10.0), \
            f"member {probe} came back after a repeated purge"
    assert wait_for(
        lambda: _sscan_db(redis, "EXISTS", _sscan_tag_key(tag)) == "0",
        timeout=10.0), "the repeated purge did not delete the emptied tag key"


def test_l2_tag_cap_and_dedup(ng: Nginx, origin: Origin,
                              redis: RedisServer) -> None:
    """PERF-2: the upstream-controlled cache_turbo_tag value is bounded. A
    request naming more than MAX_TAGS (16) distinct tags indexes only the first
    16; duplicate tags in one value are SADD'd once (idempotent + no extra
    connection). Guards against a hostile origin fanning out unbounded SADDs."""
    obj = l2_key("/l2tcap/x")
    # 30 distinct tags -> only the first 16 should index the object.
    tags = ",".join(f"cap{i}" for i in range(30))
    for i in range(30):
        redis.cli("DEL", tag_key(f"cap{i}"))
    s, _, _ = fetch(ng.port, f"/l2tcap/x?t={tags}")
    assert s == 200, f"cap prime status {s}"
    assert wait_for(lambda: redis.cli("SISMEMBER", tag_key("cap0"), obj) == "1"), \
        "first tag was not indexed"
    indexed = sum(1 for i in range(30)
                  if redis.cli("SISMEMBER", tag_key(f"cap{i}"), obj) == "1")
    assert indexed == 16, f"expected exactly 16 tags indexed (cap), got {indexed}"

    # dedup: the same tag repeated still yields one membership.
    obj2 = l2_key("/l2tcap/y")
    redis.cli("DEL", tag_key("dup"))
    s, _, _ = fetch(ng.port, "/l2tcap/y?t=dup,dup,dup,dup")
    assert s == 200
    assert wait_for(lambda: redis.cli("SISMEMBER", tag_key("dup"), obj2) == "1"), \
        "deduped tag was not indexed"
    assert redis.cli("SCARD", tag_key("dup")) == "1", \
        "duplicate tag produced more than one membership"


def test_l2_tag_cap_purge_reports_degraded(ng: Nginx, origin: Origin,
                                            redis: RedisServer) -> None:
    """TAG-CAP-SILENT-DROP: a purge-by-tag must report "complete":false when
    the purged tag was one that got silently truncated by the MAX_TAGS cap
    (filters.c's _body_filter_tag_index), exactly as it already does for a
    tag-index write dropped at the transport (tag_index_drops,
    test_tagidx_purge_reports_degraded_after_dropped_index_write in
    areas/policy.py).

    Before this fix, tag_cap_drops did not exist and the by-tag purge reply
    read ONLY tag_index_drops (a different fault class: a transport failure
    for a tag that WAS selected). A tag past the cap was never selected in
    the first place, so its purge went through the ordinary clean-enumeration
    path and reported plain {"purged":N} while the over-cap object stayed
    resident and stale in L1 -- clean success reported over a known-incomplete
    index. This test stores an object with 30 distinct tags on /l2tcapdrop/
    (cap is 16, per test_l2_tag_cap_and_dedup's /l2tcap/ above -- same cap,
    separate zone/prefix, see below) and purges by the LAST tag in the list
    (cap29), which is guaranteed to be one of the 14 dropped past the cap.

    OWN ZONE (tcapz), not /l2tcap/'s `main`: tag_cap_drops/tag_index_drops
    are ZONE-scoped and neither self-heals, so a cap-drop landing in `main`
    would permanently poison the SILENT-INDEX-DROP option (a)/(c) tests'
    "zone starts clean" baseline in areas/policy.py (test_l9_tag_index_drop_
    is_observable, test_tagidx_purge_reports_degraded_after_dropped_index_
    write) even though a cap-drop is a different fault class from a
    tag-index transport drop. Own zone keeps the two fault classes from
    cross-contaminating each other's tests, mirroring why /tagidxdrop/ above
    uses its own redis prefix for the SAME reason at the prefix level.

    MUTATION THIS CATCHES: reverting the tag_cap_drops increment in
    filters.c, or reverting the tag_index_drops + tag_cap_drops sum in
    admin.c's ngx_http_cache_turbo_admin_purge_tag, makes this purge report a
    bare {"purged":N} (or "purged":0, since cap29 was never indexed at all)
    with no "complete" field, and this test goes red."""
    import json

    tag = "capdrop"
    tags = ",".join(f"{tag}{i}" for i in range(30))  # cap0..cap29, 30 > 16
    for i in range(30):
        redis.cli("DEL", tag_key(f"{tag}{i}", prefix="tcd:"))

    # tcapz is shared with /l2tcap/'s own cap-overflow tests (they run
    # earlier in run_all() and legitimately bump tag_cap_drops too), so this
    # asserts the counter MOVES by this store rather than starting at zero
    # -- same convention as test_l9_tag_index_drop_is_observable's delta
    # check for tag_index_drops.
    before = _admin_stat(ng, "tag_cap_drops", "/_cache_l2tcapdrop")

    obj = l2_key("/l2tcapdrop/capdrop-obj", prefix="tcd:")
    s, b0, _ = fetch(ng.port, f"/l2tcapdrop/capdrop-obj?t={tags}")
    assert s == 200 and b0, f"cap-drop prime failed: {s} {b0!r}"
    assert wait_for(lambda: redis.cli(
        "SISMEMBER", tag_key(f"{tag}0", prefix="tcd:"), obj) == "1"), \
        "first tag should have been indexed"

    after = _admin_stat(ng, "tag_cap_drops", "/_cache_l2tcapdrop")
    assert after - before >= 1, \
        (f"tag_cap_drops did not move for a response naming 30 tags against "
         f"a MAX_TAGS=16 cap: before={before} after={after}")

    # cap29 is past the cap (only cap0..cap15 make it in) -- confirm it was
    # never indexed, so the purge below can only find it via the degraded
    # report, not by actually enumerating it.
    last_tag = f"{tag}29"
    assert redis.cli("SISMEMBER", tag_key(last_tag, prefix="tcd:"), obj) \
        != "1", "cap29 should NOT be indexed -- it is past the 16-tag cap"

    s, b, _ = fetch(ng.port, f"/_cache_l2tcapdrop?tag={last_tag}",
                     method="POST")
    assert s == 200, f"cap-drop tag purge status {s}: {b}"
    reply = json.loads(b)
    assert reply["purged"] == 0, \
        (f"cap29 was never indexed, so the tag set purge must enumerate "
         f"nothing: {b}")
    assert reply.get("complete") is False, \
        (f"purge-by-tag must report 'complete':false when this zone has an "
         f"outstanding cap-drop -- otherwise it claims a complete "
         f"enumeration of a tag it never had a chance to index, while "
         f"/l2tcapdrop/capdrop-obj keeps serving stale under cap29: {b}")

    # The object is exactly what the degraded report is warning about: the
    # purge could not reach it (it was never indexed), and it is STILL
    # SERVING from L1.
    s, b1, h1 = fetch(ng.port, "/l2tcapdrop/capdrop-obj")
    assert s == 200 and h1.get("x-cache") == "HIT" and b1 == b0, \
        ("the over-cap object should have survived the purge -- if it did "
         "not, this test is no longer exercising the cap-drop case")


def test_l2_tag_purge_arg_validation(ng: Nginx, origin: Origin,
                                     redis: RedisServer) -> None:
    """AUD-TAG1: the ?tag= purge argument is taken raw from ngx_http_arg with
    no length/charset check of its own, unlike cache_turbo_tag's own tokeniser
    (test_l2_tag_cap_and_dedup et al) which caps each tag at MAX_TAG_LEN (128)
    and splits on space/tab/comma/CR/LF. The purge arg must mirror those SAME
    rules so a purge request can never even ask about a byte string the
    tokeniser could not have produced as a tag.

    ngx_http_arg does not URL-decode, and a literal space/tab/CR/LF in the
    request-target is invalid HTTP grammar -- nginx's own core parser 400s the
    request before it ever reaches our handler (verified: a raw socket sending
    '?tag=news<TAB>blog' gets nginx's stock text/html 400 page, not our JSON
    error body). So those bytes can never actually reach ngx_http_arg; the
    check against them is defense-in-depth against a DISTANT parser rather
    than something a live request can exercise, exactly like the ledger's
    note on the plain space case. Comma is the one separator byte that IS
    valid in a request-target and reaches ngx_http_arg intact, so it is what
    proves the charset check fires for real; length is proven directly since
    an over-long ASCII tag is ordinary, well-formed HTTP. Rejections take the
    existing bad-input shape for this handler: 400 with a JSON {"error": ...}
    body (see the sibling 'requires cache_turbo_redis' 400 a few lines above
    the validation)."""
    # over-length: 129 bytes, one past MAX_TAG_LEN (128).
    s, b, _ = fetch(ng.port, f"/_cache_l2?tag={'a' * 129}", method="POST")
    assert s == 400, f"129-byte tag should be rejected, got {s}: {b}"
    assert "invalid tag" in json.loads(b)["error"], \
        f"expected an 'invalid tag' error for an over-length tag, got {b}"

    # exactly at the cap (128 bytes) must NOT be rejected by the length check
    # -- proves the check is > not >=. (Backend absent path already covered by
    # the 'requires cache_turbo_redis' test elsewhere; this only needs to get
    # past the length gate, so any redis-backed status other than the
    # over-length 400 proves it.)
    s, b, _ = fetch(ng.port, f"/_cache_l2?tag={'b' * 128}", method="POST")
    assert s == 200, f"exactly-128-byte tag should pass validation, got {s}: {b}"

    # comma: a real, unencoded query byte that reaches ngx_http_arg intact.
    s, b, _ = fetch(ng.port, "/_cache_l2?tag=news,blog", method="POST")
    assert s == 400, f"comma in tag should be rejected, got {s}: {b}"
    assert "invalid tag" in json.loads(b)["error"], \
        f"expected an 'invalid tag' error for a comma-bearing tag, got {b}"

    # Positive control: an ordinary legitimate tag purges exactly as before --
    # proves the new check does not over-reject real traffic. /l2tcap/ takes
    # its tag from $arg_t so a custom tag name can be primed here.
    redis.cli("DEL", tag_key("valtest"))
    path = "/l2tcap/valtest-obj"
    fetch(ng.port, f"{path}?t=valtest")               # miss -> origin -> store+tag
    obj = l2_key(path)
    assert wait_for(lambda: redis.cli("SISMEMBER", tag_key("valtest"),
                                       obj) == "1"), \
        "object never joined tag set 'valtest'"
    s, b, _ = fetch(ng.port, "/_cache_l2?tag=valtest", method="POST")
    assert s == 200, f"legitimate tag purge should succeed, got {s}: {b}"
    assert json.loads(b)["purged"] == 1, f"expected 1 purged, got {b}"
    assert wait_for(lambda: redis.cli("EXISTS", tag_key("valtest")) == "0"), \
        "legitimate tag purge should still remove the tag set"


def test_l2_tag_add_batched_one_op(ng: Nginx, origin: Origin,
                                   redis: RedisServer) -> None:
    """L9: a store naming N tags indexes them in ONE pipelined Redis op, not N.

    /l2tcap/ carries no keepalive=, so every op dials a fresh socket and Redis'
    total_connections_received tracks the op count directly. A 12-tag store
    costs 1 SET + 1 batched tag op; before L9 it cost 1 SET + 12 tag ops, so
    the pre-L9 tree fails this by roughly an order of magnitude.

    Membership is asserted too: batching must not lose a tag (the existing
    cap/dedup tests would pass either way, since they only check membership)."""
    ntags = 12
    stamp = time.time()
    uri = f"/l2tcap/batch-{stamp}"
    obj = l2_key(uri)
    tags = [f"b{stamp}-{i}" for i in range(ntags)]
    for t in tags:
        redis.cli("DEL", tag_key(t))

    # NOTE: redis.cli() shells out to redis-cli and opens its OWN connection
    # per call, so NOTHING may touch redis between the two _redis_conns_received
    # readings -- a SISMEMBER poll inside the window counts as module traffic
    # and inflates the result. Measure the fetch alone; verify membership after.
    before = _redis_conns_received(redis)
    s, _, _ = fetch(ng.port, f"{uri}?t={','.join(tags)}")
    assert s == 200, f"batch prime status {s}"
    time.sleep(0.6)          # let the fire-and-forget ops settle
    conns = _redis_conns_received(redis) - before

    # every tag must still be indexed -- batching must not drop one
    assert wait_for(lambda: all(
        redis.cli("SISMEMBER", tag_key(t), obj) == "1" for t in tags)), \
        "batched tag_add did not index every tag"

    # 1 GET (miss) + 1 SET (write-through) + 1 batched tag op = ~3. Allow slack
    # for retries/probes but stay far below the pre-L9 1 + 1 + ntags.
    assert conns < ntags, \
        f"tag_add was not batched: {conns} connections for {ntags} tags " \
        f"(pre-L9 cost ~{ntags + 2}; batched should be ~3)"


class _TagRenewOrigin:
    """An origin that answers a conditional request for an unchanged page with
    a 304. `tags[path]` holds the X-Cache-Tags value of its 200 and of its 304,
    None for no header. An answer for `held` waits for `release`."""

    def __init__(self) -> None:
        self.version: dict[str, int] = {}
        self.tags: dict[str, tuple[str | None, str | None]] = {}
        self.hits: collections.Counter[tuple[str, int]] = collections.Counter()
        self.held = ""
        self.arrived = threading.Event()
        self.release = threading.Event()
        self.answered = threading.Event()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                version = outer.version.get(self.path, 1)
                etag = f'"{version}"'
                same = self.headers.get("If-None-Match") == etag
                tags = outer.tags.get(self.path, (None, None))[same]
                body = b"" if same else f"v{version}".encode()
                outer.hits[self.path, 304 if same else 200] += 1
                held = self.path == outer.held
                if held:
                    outer.arrived.set()
                    outer.release.wait(30)
                self.send_response(304 if same else 200)
                self.send_header("ETag", etag)
                if tags is not None:
                    self.send_header("X-Cache-Tags", tags)
                if not same:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                if held:
                    outer.answered.set()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.02,),
                         daemon=True).start()

    def stop(self) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


class _TagRenewNode(Nginx):
    """One worker; pages are fresh for 1s and serveable for 8s, and a stale
    page is refreshed by its first hit. /const/ has a constant tag, the other
    locations take the tags from the origin."""

    PREFIX = "tagrenew:"
    lock_ttl = "1s"

    def write_config(self, sr_off: bool = False) -> None:
        del sr_off
        for name in ("conf", "logs"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        load = f"load_module {self.module};\n" if self.module else ""
        redis = (f"cache_turbo_redis 127.0.0.1:{self.redis_port} "
                 f"prefix={self.PREFIX};")

        def location(path: str, tag: str, extra: str = "") -> str:
            return f"""
        location {path} {{
            cache_turbo            tr;
            cache_turbo_key        $uri;
            cache_turbo_valid      1s;
            cache_turbo_stale_mult 8;
            cache_turbo_beta       1000;
            cache_turbo_keep_stale off;
            cache_turbo_lock_ttl   {self.lock_ttl};
            cache_turbo_tag        {tag};
            {redis}
            {extra}
            proxy_pass http://127.0.0.1:{self.origin_port};
        }}
"""
        (self.root / "conf" / "nginx.conf").write_text(f"""{load}\
worker_processes 1;
pid {self.root}/nginx.pid;
error_log {self.root}/logs/error.log notice;

events {{ worker_connections 64; }}

http {{
    access_log off;
    cache_turbo_zone name=tr 1m;

    server {{
        listen 127.0.0.1:{self.port};
{location("/", "$upstream_http_x_cache_tags")}
{location("/hidden/", "$upstream_http_x_cache_tags",
          "proxy_hide_header X-Cache-Tags;")}
{location("/const/", "c1")}
        location = /_cache {{
            cache_turbo_admin tr;
            {redis}
        }}
    }}
}}
""", encoding="ascii")


class _TagRenewRig:
    """The node, its origin and the tag index both write to."""

    def __init__(self, node: Nginx, origin: _TagRenewOrigin,
                 redis: RedisServer) -> None:
        self.node = node
        self.origin = origin
        self.redis = redis

    @staticmethod
    def key(tag: str) -> str:
        return tag_key(tag, prefix=_TagRenewNode.PREFIX)

    def indexed(self, tag: str) -> bool:
        return self.redis.cli("SCARD", self.key(tag)) == "1"

    def get(self, path: str) -> str:
        """The page body; a page is never refused."""
        status, body, headers = fetch(self.node.port, path)
        assert status == 200, f"{path}: {status} {headers}"
        return str(body)

    def renew(self, path: str) -> None:
        """Read the page until the origin has answered one more 304 for it."""
        before = self.origin.hits[path, 304]

        def renewed() -> bool:
            assert self.get(path) == "v1", path
            return self.origin.hits[path, 304] > before

        assert wait_for(renewed, timeout=6.0), \
            f"{path} was not revalidated: {dict(self.origin.hits)}"

    def expire_index(self, *tags: str) -> None:
        """Drop the index entries of a page, as Redis does once the lifetime
        of the first store is over."""
        for tag in tags:
            assert wait_for(lambda t=tag: self.indexed(t)), \
                f"the store did not index {tag}"
        self.redis.cli("DEL", *(self.key(tag) for tag in tags))

    def purge(self, tag: str) -> int:
        status, body, _ = fetch(self.node.port, f"/_cache?tag={tag}",
                                method="POST")
        assert status == 200, f"purge of {tag}: {status} {body}"
        return int(json.loads(body)["purged"])

    def refreshes_ended(self) -> int:
        """Background refreshes nginx has finished, whatever their outcome."""
        status, body, _ = fetch(self.node.port, "/_cache")
        assert status == 200, f"stats: {status} {body}"
        stats = json.loads(body)
        return int(stats["refresh_successes"]) + int(stats["refresh_failures"])


@contextlib.contextmanager
def _tag_renew_rig(ng: Nginx, redis: RedisServer, slug: str,
                   lock_ttl: str = "1s") -> Iterator[_TagRenewRig]:
    origin = _TagRenewOrigin()
    node = _TagRenewNode(ng.binary, ng.module, ng.root.parent / slug,
                         ng.port + PORT_OFFSETS["l2_tag_renew_node"],
                         origin.port, ng.runner_raw, ng.single_process,
                         redis.port)
    node.lock_ttl = lock_ttl
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield _TagRenewRig(node, origin, redis)
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()
        origin.stop()


def test_l2_tag_index_renewed_by_304(ng: Nginx, redis: RedisServer) -> None:
    """A page kept alive by 304s must stay purgeable by its tags after the
    index entry of its store has expired. The 304 need not repeat the tag
    header, and a tag that only the 304 carries counts as well."""
    # page -> tag header of its 200 and its 304, tag of the store, purged tag
    pages: dict[str, tuple[str | None, str | None, str, str]] = {
        "/silent": ("s1", None, "s1", "s1"),
        "/hidden/page": ("h1", None, "h1", "h1"),
        "/const/page": (None, None, "c1", "c1"),
        "/changed-old": ("o1", "o2", "o1", "o1"),
        "/changed-new": ("n1", "n2", "n1", "n2"),
    }
    with _tag_renew_rig(ng, redis, "tag-renew") as rig:
        for path, (full, renewed, stored, _) in pages.items():
            rig.origin.tags[path] = (full, renewed)
            assert rig.get(path) == "v1"
            rig.expire_index(stored)
        for path in pages:
            rig.renew(path)
        wanted = {tag for page in pages.values() for tag in page[2:]}
        wait_for(lambda: all(rig.indexed(tag) for tag in wanted))
        lost = sorted(tag for tag in wanted if not rig.indexed(tag))
        kept = {}
        for path, (_, _, _, tag) in pages.items():
            rig.origin.version[path] = 2
            purged = rig.purge(tag)
            body = rig.get(path)
            if (purged, body) != (1, "v2"):
                kept[path] = (tag, purged, body)
        assert not lost and not kept, (
            f"tags not indexed again by the 304: {lost}; "
            f"pages that survived their purge: {kept}")


def test_l2_tag_untagged_page_renewed_by_304(ng: Nginx,
                                             redis: RedisServer) -> None:
    """A page stored without tags is known to have none, so a 304 renews it;
    it must not be fetched in full on every refresh."""
    with _tag_renew_rig(ng, redis, "tag-renew-none") as rig:
        assert rig.get("/untagged") == "v1"
        rig.renew("/untagged")
        rig.renew("/untagged")
        assert rig.origin.hits["/untagged", 200] == 1, (
            f"an untagged page was fetched again: {dict(rig.origin.hits)}")


def test_l2_tag_unknown_tags_fetch_full_page(ng: Nginx,
                                             redis: RedisServer) -> None:
    """The L2 copy does not carry the tags. A page filled from L2 must be
    refreshed by a full fetch, which brings them; after that a 304 will do.
    Requests that arrive during that fetch get the old page and do not go to
    the origin."""
    path = "/froml2"
    # The lease outlasts the held fetch, so no request may take it over.
    with _tag_renew_rig(ng, redis, "tag-renew-l2", lock_ttl="3s") as rig:
        rig.origin.tags[path] = ("l1", None)
        assert rig.get(path) == "v1"
        rig.expire_index("l1")
        key = l2_key(path, prefix=_TagRenewNode.PREFIX)
        assert wait_for(lambda: redis.cli("EXISTS", key) == "1"), \
            "the page never reached L2"
        rig.node.stop()
        rig.node.start()                # an empty L1
        rig.origin.hits.clear()
        rig.origin.held = path          # the first hit may already refresh

        status, body, headers = fetch(rig.node.port, path)
        assert (status, body) == (200, "v1") and "x-cache" in headers, (
            f"the page did not come from L2: {status} {headers}")

        def refreshed() -> bool:
            assert rig.get(path) == "v1"
            return rig.origin.arrived.is_set()

        assert wait_for(refreshed, timeout=6.0), "the page was not refreshed"
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            bodies = list(pool.map(rig.get, [path] * 16))
        assert bodies == ["v1"] * 16, bodies
        assert dict(rig.origin.hits) == {(path, 200): 1}, (
            "a page with unknown tags was revalidated instead of fetched: "
            f"{dict(rig.origin.hits)}")
        rig.origin.release.set()
        assert wait_for(lambda: rig.indexed("l1")), \
            "the full fetch did not index the tag"
        rig.renew(path)
        rig.renew(path)
        assert rig.origin.hits[path, 200] == 1, dict(rig.origin.hits)


def test_l2_tag_purge_during_304_wins(ng: Nginx, redis: RedisServer) -> None:
    """A purge by tag that lands while a 304 is on its way must win: the page
    is gone, and the late 304 writes no index entry for it."""
    path = "/race"
    with _tag_renew_rig(ng, redis, "tag-renew-race") as rig:
        # The 304 carries the tag, so a late one has something to write.
        rig.origin.tags[path] = ("r1", "r1")
        assert rig.get(path) == "v1"
        rig.expire_index("r1")
        rig.renew(path)
        assert wait_for(lambda: rig.indexed("r1")), \
            "the 304 did not renew the tag index"

        before = rig.origin.hits[path, 304]
        rig.origin.held = path

        def waiting() -> bool:
            assert rig.get(path) == "v1"
            return rig.origin.arrived.is_set()

        assert wait_for(waiting, timeout=6.0), "no 304 was held"
        assert rig.origin.hits[path, 304] > before, \
            "the held response was not a 304"
        rig.origin.version[path] = 2
        rig.origin.tags[path] = ("r2", None)
        assert rig.purge("r1") == 1, "the purge missed the page"
        assert not rig.indexed("r1"), "the purge left the tag set behind"
        ended = rig.refreshes_ended()
        rig.origin.release.set()
        assert rig.origin.answered.wait(10), "the held 304 was not sent"
        # Sent is not handled: look only after nginx has finished the refresh.
        assert wait_for(lambda: rig.refreshes_ended() > ended), \
            "nginx did not finish the refresh that got the held 304"

        assert rig.get(path) == "v2", "the late 304 brought the page back"
        assert wait_for(lambda: rig.indexed("r2")), \
            "the new page was not indexed"
        assert not rig.indexed("r1"), \
            "a 304 that lost to the purge wrote the tag index"
        assert rig.get(path) == "v2"


def _spawn_node(ng: Nginx, name: str, port_offset: int) -> Nginx:
    """Start an independent nginx (own root, same backends and origin) so a
    cross-node test can observe two cache instances sharing one L2."""
    b = Nginx(ng.binary, ng.module, ng.root.parent / name,
              ng.port + port_offset, ng.origin_port, ng.runner_raw,
              ng.single_process, ng.redis_port, memcached_port=ng.memcached_port)
    b.write_config()
    b.config_test()
    b.start()
    return b


def test_l2_memcached_variant_purge_refills(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Purge a varied URL and refill its variants on a peer sharing L2."""
    path = "/mc/variant-purge-refill"
    uri = f"{path}?v=al"
    control = "/mc/variant-purge-control?v=al"
    marker = l2_key(f"{path}\x1fvarymark", prefix="mc:")
    en = {"Accept-Language": "en"}
    languages = ("en", "de")
    old: dict[str, bytes] = {}

    for lang in languages:
        headers = {"Accept-Language": lang}
        status, old[lang], response = fetch(ng.port, uri, headers)
        assert status == 200 and "x-cache" not in response
        assert fetch(ng.port, uri, headers)[1] == old[lang]
        obj = l2_key(f"{path}\x1fgen=0\x1flang2={lang}", prefix="mc:")
        assert wait_for(lambda key=obj: mc.exists(key)), lang
    assert old["en"] != old["de"]
    assert wait_for(lambda: (mc.get(marker) or b"")[-1:] == b"\x00")
    status, unaffected, _ = fetch(ng.port, control, en)
    assert status == 200

    status, reply, _ = fetch_raw(ng.port, uri, method="PURGE")
    assert status == 200 and json.loads(reply) == {"purged": 1}, reply
    assert wait_for(lambda: (mc.get(marker) or b"")[-1:] == b"\x01")

    peer = _spawn_node(ng, "server-mc-variant-purge-refill",
                       PORT_OFFSETS["l2_memcached_cold_reader"])
    try:
        origin_path = "/variant-purge-refill?v=al"
        for lang in languages:
            headers = {"Accept-Language": lang}
            before = origin.hits_for(origin_path)
            status, new, response = fetch(peer.port, uri, headers)
            assert status == 200 and "x-cache" not in response
            assert new != old[lang] and origin.hits_for(origin_path) == before + 1
            status, cached, response = fetch(peer.port, uri, headers)
            assert status == 200 and cached == new and response.get("x-cache") == "HIT"
            assert origin.hits_for(origin_path) == before + 1
        status, cached, response = fetch(ng.port, control, en)
        assert status == 200 and cached == unaffected and response.get("x-cache") == "HIT"
        assert (mc.get(marker) or b"")[-1:] == b"\x01"
    finally:
        peer.stop()
        peer.assert_clean_logs()
    drain_origin(origin)


def test_l2_memcached_cold_purge_reports_incomplete(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A cold purger still sends the base DELETE, then reports uncertainty.

    A fresh reader must be able to resolve the writer's old variant through
    the shared marker after the incomplete purge. The warm writer can purge
    that variant by advancing the generation.
    """
    variant_uri = "/mc/cold-purge-variant"
    uri = f"{variant_uri}?v=al"
    base_uri = "/mc/cold-purge-base"
    headers = {"Accept-Language": "en"}
    base_key = l2_key(base_uri, prefix="mc:")
    variant_marker = l2_key(f"{variant_uri}\x1fvarymark", prefix="mc:")
    variant_key = l2_key(f"{variant_uri}\x1fgen=0\x1flang2=en", prefix="mc:")

    status, original, response = fetch(ng.port, uri, headers)
    assert status == 200 and "x-cache" not in response
    # The marker is a blob ending with the [bits][generation] payload.
    assert wait_for(lambda: (mc.get(variant_marker) or b"")[-1:] == b"\x00"), \
        "writer's initial generation never reached L2"
    # The marker and variant use separate writes to Memcached.
    assert wait_for(lambda: mc.exists(variant_key)), "writer's variant never reached L2"
    assert fetch(ng.port, base_uri)[0] == 200
    assert wait_for(lambda: mc.exists(base_key)), "writer's base object never reached L2"

    purger = _spawn_node(ng, "server-mc-cold-purger",
                         PORT_OFFSETS["l2_memcached_cold_purger"])
    try:
        status, body, _ = fetch_raw(purger.port, uri, method="PURGE")
        assert status == 500, f"cold peer acknowledged a base-only purge: {status} {body!r}"
        incomplete = {"purged": 0, "l2": "incomplete",
                      "error": "purge incomplete", "complete": False}
        assert json.loads(body) == incomplete

        status, body, _ = fetch_raw(purger.port, base_uri, method="PURGE")
        assert status == 500 and json.loads(body) == incomplete
        assert wait_for(lambda: not mc.exists(base_key)), "cold PURGE did not delete the base key"

        status, body, _ = fetch_raw(purger.port, "/cor5l1/cold-purge-absent", method="PURGE")
        assert status == 200 and json.loads(body) == {"purged": 0}
    finally:
        purger.stop()
        purger.assert_clean_logs()

    reader = _spawn_node(ng, "server-mc-cold-reader",
                         PORT_OFFSETS["l2_memcached_cold_reader"])
    try:
        hits = origin.hits_for("/cold-purge-variant?v=al")
        status, body, response = fetch(reader.port, uri, headers)
        assert status == 200 and body == original and response.get("x-cache") == "HIT"
        assert origin.hits_for("/cold-purge-variant?v=al") == hits
    finally:
        reader.stop()
        reader.assert_clean_logs()

    status, body, _ = fetch_raw(ng.port, uri, method="PURGE")
    assert status == 200 and json.loads(body)["purged"] == 1
    assert wait_for(lambda: (mc.get(variant_marker) or b"")[-1:] == b"\x01"), \
        "warm purger did not advance the shared generation"
    status, body, response = fetch(ng.port, uri, headers)
    assert status == 200 and body != original and "x-cache" not in response
    assert origin.hits_for("/cold-purge-variant?v=al") == hits + 1


def test_multinode_lock(ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """v4-2: two nginx nodes sharing one Redis collapse a stale-key refresh to a
    SINGLE origin regen via the cross-node SET NX PX lock. Without the lock both
    nodes' dice would each reach origin (== 2)."""
    uri = "/lock/mn"
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    # nginx strips the /lock/ prefix before proxying, so the origin logs "/mn"
    # -- same convention as test_cross_node_won_stale_body's "won" slug.
    slug = "mn"

    # Node A primes the key: origin -> L1_A + L2 fresh.
    sa, body_a, ha = fetch(ng.port, uri)
    assert sa == 200 and "x-cache" not in ha, "A should miss to origin first"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "A never wrote the object to L2"

    b = _spawn_node(ng, "server-mn", 6)
    try:
        # Node B fills its L1 from the shared L2 (HIT, no origin) -> both hold it.
        sb, body_b, hb = fetch(b.port, uri)
        assert sb == 200 and body_b == body_a, "B should L2-fill A's body"
        assert hb.get("x-cache") == "HIT", \
            f"B fill X-Cache={hb.get('x-cache')} (expected an L2-fill HIT)"

        # Wait until the entry is stale on BOTH nodes. Each node's L1 is fresh
        # for valid=2s from its own store; B stored its copy last (~now), so a
        # 2.5s sleep puts both past fresh yet well inside the 8s stale window.
        time.sleep(2.5)                            # stale on both, still < 8s
        drain_origin(origin)       # absorb any stray async bg before counting
        # FLAKE-L2-PAIRWISE: path-scoped, not the global `hits`. Node B is live
        # for this whole window and fires its own async bg refreshes; a global
        # delta counts those too, so the single-flight assertion below could
        # read 2 regens when the cross-node lock did its job perfectly. Also
        # decouples this test from whatever the PREVIOUS test left in flight.
        base = origin.hits_for(slug)

        # Hammer both nodes through the stale window. The dice fires a refresh on
        # at least one; the NX lock lets exactly one node reach origin.
        deadline = time.time() + 1.5
        while time.time() < deadline:
            fetch(ng.port, uri)
            fetch(b.port, uri)
            time.sleep(0.05)
        time.sleep(0.4)                            # let any in-flight regen land

        regens = origin.hits_for(slug) - base
        assert regens == 1, \
            f"cross-node single-flight failed: {regens} origin regens (want 1)"

        time.sleep(0.2)
        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()
        drain_origin(origin)   # v8: settle async bg refreshes before next test
        # FLAKE-L2-PAIRWISE: drain_origin() settles ORIGIN traffic only. The
        # regen this test provokes also writes the new generation back to L2,
        # and that Redis SET can still be in flight after the origin goes
        # quiet, leaking a tail into the next dispatched test. DEL this
        # test's own L2 + lock keys so a late SET lands on a key nothing else
        # reads instead of racing the next test's fixture.
        redis.cli("DEL", l2_key(uri), lock_key(uri))


def _redis_get_calls(redis: RedisServer) -> str:
    """Cumulative GET call count from Redis's own INFO commandstats -- an
    oracle external to the module under test, so it cannot be fooled by a
    log line the module chose (or forgot) to emit. Returns "0" if the server
    has served no GETs yet (no cmdstat_get line at all)."""
    out = redis.cli("INFO", "commandstats")
    for line in out.splitlines():
        if line.startswith("cmdstat_get:"):
            # cmdstat_get:calls=N,usec=...,...
            for field in line.split(":", 1)[1].split(","):
                if field.startswith("calls="):
                    return field[len("calls="):]
    return "0"


def test_l2_vary_marker_cold_node_finds_peer_variant(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """P3-5: the auto-Vary marker is L1-only and node-local BY DESIGN, but
    before this fix the L2 consult for a varied URL used the BASE key
    (ctx->key_hash), which a varied URL's base slot never populates -- so a
    node with no L1 marker (a fresh node, a restart, an LRU-evicted marker)
    missed L1 AND L2 even though a peer had already classified + stored the
    variant in the SAME shared Redis. That defeats the whole point of a
    shared L2 tier for any Vary-emitting origin with auto_vary on (the
    default).

    Node A (`ng`) primes ONE variant of a Vary: Origin URL on /cor5/ (auto_vary
    + Redis, COR-5 location). Node B is a FRESHLY SPAWNED, entirely separate
    nginx sharing the same Redis -- its L1 has never seen this URL at all, so
    it is the cold node the plan describes without needing any eviction
    trick. Before the fix, B's first request for the SAME variant must MISS
    both tiers (fresh origin hit, X-Cache absent). After the fix, B's L2
    consult finds the marker (write-through by marker_store on A's store)
    and resolves straight to A's variant in Redis -- no new origin hit, body
    matches A's.

    Oracle is origin.hits_for(the concrete path), NOT body equality alone: a
    passthrough MISS that happens to return byte-identical JSON on both nodes
    (same gen counter momentarily) would satisfy body==body without ever
    having consulted L2 -- see the mutation-verify note in the PR body for
    the assertion that actually caught this."""
    uri = "/cor5/vmark?v=or"
    l2_uri = "/vmark?v=or"          # nginx strips /cor5/ before proxying
    origin_hdr = {"Origin": "https://cold-node.example"}

    redis.cli("KEYS", "ct:*")       # smoke: backend reachable before priming

    base = origin.hits_for(l2_uri)

    # Node A primes this variant: cold -> origin -> L1_A (marker + variant) +
    # L2 write-through (both the variant object AND, after this fix, the
    # marker itself).
    sa, body_a, ha = fetch(ng.port, uri, origin_hdr)
    assert sa == 200 and "x-cache" not in ha, \
        f"A's first fetch should MISS to origin, got X-Cache={ha.get('x-cache')}"
    assert origin.hits_for(l2_uri) - base == 1, \
        "A's prime should cost exactly one origin hit"

    # The variant object must actually be in L2 before B can possibly find
    # it -- this is the store side, already covered elsewhere; just gate on
    # it so a slow async write-through can't flake this test.
    assert wait_for(lambda: redis.cli("KEYS", "ct:*") != ""), \
        "auto-Vary store never reached L2 at all"

    b = _spawn_node(ng, "server-vmark-cold", 8)
    try:
        # Node B: entirely fresh L1, has NEVER looked up this URL -- the
        # exact "cold node" the plan describes, no eviction needed.
        origin_before_b = origin.hits_for(l2_uri)
        sb, body_b, hb = fetch(b.port, uri, origin_hdr)

        assert sb == 200, f"B's fetch failed: {sb}"
        assert body_b == body_a, \
            (("B served a DIFFERENT body than A's stored variant -- either "
              "it went to origin for a fresh gen, or (far worse) it resolved "
              "the WRONG variant"), body_a, body_b)
        assert origin.hits_for(l2_uri) - origin_before_b == 0, (
            "B went to the ORIGIN instead of finding A's variant in L2 -- "
            "the L2-backed marker consult on B's cold L1 either did not "
            "run or did not resolve the variant key "
            f"(X-Cache={hb.get('x-cache')!r})")
        assert hb.get("x-cache") == "HIT", \
            f"B's marker-cold read should still land an L2 HIT, got {hb}"

        # Second read on B must now be an L1 HIT (self-healed marker) with
        # STILL no new origin traffic, AND -- the warm-path claim -- no extra
        # L2 round trip: the marker consult must fire ONLY on the marker-cold
        # path, never once B's own L1 marker is warm. Oracle is Redis's own
        # GET call counter (INFO commandstats), not a log grep or a timing
        # budget: B's ordinary object GET still fires on every miss regardless
        # of the marker, so the assertion is on the DELTA staying at the
        # pre-fix baseline (this same request, right before the marker
        # self-heal landed, already issued its own object GET as part of a
        # normal L2 consult) rather than on an absolute zero.
        gets_before = int(_redis_get_calls(redis))
        origin_before_b2 = origin.hits_for(l2_uri)
        _, body_b2, hb2 = fetch(b.port, uri, origin_hdr)
        assert body_b2 == body_a
        assert origin.hits_for(l2_uri) - origin_before_b2 == 0
        assert hb2.get("x-cache") == "HIT"
        gets_after = int(_redis_get_calls(redis))
        assert gets_after - gets_before == 0, (
            "B's SECOND read (L1 marker now self-healed) issued a Redis GET "
            "at all -- the marker-warm path must resolve entirely from L1 "
            f"and pay NO L2 round trip, got {gets_after - gets_before} GETs")

        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()
        drain_origin(origin)
        redis.cli("FLUSHDB")

    for leg in (_cold_wait_variant_switch_leg, _cold_wait_stale_answer_leg,
                _cold_wait_revalidate_leg):
        try:
            leg(ng, origin, redis)
        finally:
            redis.cli("FLUSHDB")


def _c2_purge_stops_peer(ng: Nginx, origin: Origin, redis: RedisServer,
                         base_path: str, revalidate_window: float,
                         require_healed: bool) -> None:
    """c-2 shared driver. `base_path` is /c2revalidate/ (window=1s, the fix
    ON) or /c2revalidate0/ (window=0, the fix OFF -- today's behaviour).

    Node A primes a variant and self-heals a SECOND node B's own L1 marker
    (the marker-cold-finds-peer path this row's fix reuses, proven above by
    test_l2_vary_marker_cold_node_finds_peer_variant). B is then warm and
    resolves entirely from its own L1 -- the gap this row closes. A PURGEs
    the base; on the Redis-backed COR-5 path a PURGE DELETES the L2 marker +
    every variant (purge.c: backend->del(clcf, mk), never a gen-bump -- the
    gen-bump path is L1-only/memcached only), so B's still-warm L1 marker is
    now provably stale versus the authoritative L2 state.

    Oracle: origin.hits_for() on the concrete upstream path, mirroring the
    cold-node test's own reasoning -- a stale L1 HIT on B would return the
    SAME (pre-purge) body without ever touching the origin, which body
    equality alone cannot distinguish from a correct re-fetch that happens
    to race to the same bytes. `require_healed` controls what "success"
    means for the caller: True asserts B eventually serves FRESH (post-purge
    generation) content; False asserts B is STILL serving the stale
    pre-purge body at the same point in time -- the negative control's own
    positive assertion, not merely the absence of the True-side one."""
    uri = f"{base_path}c2check?v=al"
    origin_hdr = {"Accept-Language": "en"}

    # A primes; B self-heals its OWN L1 marker off A's L2 write-through
    # (identical mechanism to test_l2_vary_marker_cold_node_finds_peer_variant).
    sa, body_a, ha = fetch(ng.port, uri, origin_hdr)
    assert sa == 200 and "x-cache" not in ha, \
        f"A's first fetch should MISS to origin, got X-Cache={ha.get('x-cache')}"
    assert wait_for(lambda: redis.cli("KEYS", "*") != ""), \
        "auto-Vary store never reached L2 at all"

    b = _spawn_node(ng, f"server-c2-{'on' if require_healed else 'off'}", 10)
    try:
        sb, body_b0, hb0 = fetch(b.port, uri, origin_hdr)
        assert sb == 200 and body_b0 == body_a, \
            "B should L2-fill A's variant via the marker-cold consult"
        assert hb0.get("x-cache") == "HIT"

        # B's SECOND read must now resolve entirely from its own (just
        # self-healed) warm L1 marker -- the exact state a peer's PURGE has
        # to reach through.
        origin_before = origin.hits_for("c2check")
        _, body_b1, hb1 = fetch(b.port, uri, origin_hdr)
        assert body_b1 == body_a and hb1.get("x-cache") == "HIT"
        assert origin.hits_for("c2check") - origin_before == 0, \
            "B's second read should resolve from its own warm L1 marker, " \
            "not pay another round trip"

        # A PURGEs the base. On the redis-backed COR-5 path this deletes the
        # L2 marker + every variant outright.
        s, purge_body, _ = fetch_raw(ng.port, f"{base_path}c2check?v=al",
                                     method="PURGE")
        assert s == 200, f"PURGE status {s}: {purge_body}"

        # Give the revalidation window room to elapse (only meaningful when
        # revalidate_window > 0; a 0-window location never arms it, so this
        # sleep is inert there -- the negative control still exercises the
        # SAME wall-clock budget as the positive case, which is the point:
        # nothing about elapsed time alone should matter with the knob off).
        time.sleep(revalidate_window + 0.7)

        origin_before2 = origin.hits_for("c2check")
        _, body_b2, hb2 = fetch(b.port, uri, origin_hdr)

        if require_healed:
            assert body_b2 != body_a, (
                ("B (peer node) served the OLD variant body AFTER A's PURGE "
                 "and past the revalidation window -- cross-node marker "
                 "staleness was not closed"),
                body_a, body_b2)
            assert "x-cache" not in hb2 or hb2.get("x-cache") != "HIT", (
                "B's post-PURGE, post-window read must not be a stale L1 "
                f"HIT, got X-Cache={hb2.get('x-cache')!r}")
        else:
            assert body_b2 == body_a, (
                ("NEGATIVE CONTROL FAILED: with "
                 "cache_turbo_vary_marker_revalidate 0, B (peer node) is "
                 "EXPECTED to keep serving the stale pre-PURGE variant "
                 "(today's unbounded behaviour) -- it did not, so this test "
                 "shape does not actually discriminate the fix from the "
                 "no-fix baseline"),
                body_a, body_b2)
            assert hb2.get("x-cache") == "HIT", (
                "negative control: B should still be resolving the stale "
                f"variant as an L1 HIT with the knob off, got {hb2}")
        assert origin.hits_for("c2check") - origin_before2 == \
            (1 if require_healed else 0)

        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()
        drain_origin(origin)
        redis.cli("FLUSHDB")


def test_c2_vary_marker_revalidate_closes_cross_node_staleness(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """c-2 (TODO.md 'sonnet -- serial', DECIDED design in issues.md): a warm
    L1 auto-Vary marker is authoritative and NEVER consults L2
    (access_l1()/vary_apply()), so a PURGE handled by a PEER node bumps/
    deletes the generation there but THIS node's own warm, node-local L1
    marker keeps resolving the pre-purge variant until the marker's own TTL
    (hours under keep_stale) -- unbounded staleness.

    On /c2revalidate/ (cache_turbo_vary_marker_revalidate 1s), a peer node's
    warm marker must stop resolving the pre-purge variant within window +
    slack of a PURGE landing anywhere in the cluster -- proven by origin
    hits (a fresh origin regen, X-Cache no longer a stale HIT), not body
    inequality alone (see _c2_purge_stops_peer's oracle note)."""
    _c2_purge_stops_peer(ng, origin, redis, "/c2revalidate/",
                         revalidate_window=1.0, require_healed=True)


def test_c2_vary_marker_revalidate_negative_control_knob_zero(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """c-2 negative control (DONE criterion #2, mandatory alongside the
    positive test above): cache_turbo_vary_marker_revalidate 0 on
    /c2revalidate0/ must reproduce TODAY'S (broken, pre-c-2) behaviour --
    B keeps serving the pre-PURGE variant indefinitely, proving this test
    shape genuinely discriminates the fix (window > 0) from no-fix (window
    == 0) rather than passing either way. If this assertion ever goes red on
    an unmodified /c2revalidate0/, the positive test above is not trustworthy
    evidence that c-2 did anything."""
    _c2_purge_stops_peer(ng, origin, redis, "/c2revalidate0/",
                         revalidate_window=1.0, require_healed=False)


class _MarkerFaultMemcached:
    """A Memcached proxy in front of the real one that can answer the GETs of
    chosen keys with an error reply, while every other command passes through.
    `gets` logs (time.monotonic(), key) per GET and `sets` the key of every
    successful store. A GET of a key in `hold_keys` is answered
    only once `release` is set."""

    def __init__(self, upstream: int) -> None:
        self.upstream = upstream
        self.fail_keys: set[str] = set()
        self.hold_keys: set[str] = set()
        self.release = threading.Event()
        self.gets: list[tuple[float, str]] = []
        self.sets: list[str] = []
        self.port = 0
        self.start()

    def start(self) -> None:
        """Listen; after a stop(), on the same port as before."""
        self._sock = socket.create_server(("127.0.0.1", self.port), backlog=32)
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._accept_loop, args=(self._sock,),
                         daemon=True).start()

    def stop(self) -> None:
        # shutdown() wakes the blocked accept(); close() alone does not.
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()

    def _accept_loop(self, sock: socket.socket) -> None:
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,),
                             daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError), conn, socket.create_connection(
                ("127.0.0.1", self.upstream), 5) as up, \
                conn.makefile("rb") as rd, up.makefile("rb") as up_rd:
            while line := rd.readline():
                args = line.split()
                name, key = args[0], args[1].decode()
                payload = line
                if name == b"get":
                    self.gets.append((time.monotonic(), key))
                    if key in self.hold_keys:
                        self.release.wait(30)
                    if key in self.fail_keys:
                        conn.sendall(b"SERVER_ERROR injected\r\n")
                        continue
                elif name in (b"set", b"add", b"cas"):
                    payload += rd.read(int(args[4]) + 2)
                up.sendall(payload)
                reply = up_rd.readline()
                if reply.startswith(b"VALUE"):
                    reply += up_rd.read(int(reply.split()[3]) + 2)
                    reply += up_rd.readline()
                # Logged first: the value has landed even if nginx has given up
                # on the reply.
                if name in (b"set", b"add", b"cas") and reply == b"STORED\r\n":
                    self.sets.append(key)
                conn.sendall(reply)


class _L3Node(Nginx):
    """A node whose /mc/ location gets extra directives and whose process can
    run with a preloaded library."""

    l3_directives = ""
    l3_env: dict[str, str] | None = None
    l3_timeout = ""

    def write_config(self, sr_off: bool = False) -> None:
        super().write_config(sr_off)
        if self.l3_directives:
            conf = self.root / "conf" / "nginx.conf"
            text, count = re.subn(
                r"(location /mc/ \{[^}]*?)cache_turbo_valid\s+30s;",
                lambda m: m.group(1) + self.l3_directives,
                conf.read_text(encoding="ascii"))
            assert count == 1, "the /mc/ location changed"
            conf.write_text(text, encoding="ascii")
        if self.l3_timeout:
            conf = self.root / "conf" / "nginx.conf"
            text, count = re.subn(
                r"(location /mc/ \{[^}]*?timeout=)250ms",
                lambda m: m.group(1) + self.l3_timeout,
                conf.read_text(encoding="ascii"))
            assert count == 1, "the /mc/ location changed"
            conf.write_text(text, encoding="ascii")

    def server_env(self) -> dict[str, str]:
        env = super().server_env()
        if self.l3_env:
            env.update(self.l3_env)
            # The preloaded library comes before the ASan runtime.
            env["ASAN_OPTIONS"] += ":verify_asan_link_order=0"
        return env


@contextlib.contextmanager
def _l3_node(ng: Nginx, mc: MemcachedServer, slug: str, directives: str = "",
             env: dict[str, str] | None = None, timeout: str = "",
             origin_port: int | None = None
             ) -> Iterator[tuple[Nginx, _MarkerFaultMemcached]]:
    """A second node that reaches the shared Memcached through a fault proxy.
    `directives` replace "cache_turbo_valid 30s;" in its /mc/ location,
    `timeout` its Memcached timeout and `origin_port` the shared origin."""
    proxy = _MarkerFaultMemcached(mc.port)
    b = _L3Node(ng.binary, ng.module, ng.root.parent / f"server-{slug}",
                ng.port + PORT_OFFSETS["l2_memcached_cold_reader"],
                origin_port or ng.origin_port, ng.runner_raw, ng.single_process,
                ng.redis_port, memcached_port=proxy.port)
    b.l3_directives = directives
    b.l3_env = env
    b.l3_timeout = timeout
    try:
        b.write_config()
        b.config_test()
        b.start()
        yield b, proxy
        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()
        proxy.stop()


def _wait_marker_writes(proxy: _MarkerFaultMemcached, marker: str,
                        count: int) -> None:
    """Wait for the asynchronous shared marker writes from variant stores."""
    assert wait_for(lambda: proxy.sets.count(marker) >= count), (
        f"B's {count} writes of {marker} never reached L2: {proxy.sets}")


def _module_log_tail(ng: Nginx, start: int) -> str:
    """The last 20 lines after byte offset `start` of the error log that name
    the module or report a problem."""
    log = (ng.root / "logs" / "error.log").read_bytes()[start:]
    lines = [line for line in log.decode("utf-8", "replace").splitlines()
             if re.search(r"cache_turbo|\[(warn|error|crit|alert|emerg)\]", line)]
    return "\n".join(lines[-20:])


def _l3_purge_during_failed_check(
        ng: Nginx, origin: Origin, mc: MemcachedServer, slug: str,
        body: Callable[[Nginx, _MarkerFaultMemcached, str, dict[str, bytes]],
                       None],
        directives: str = "",
        prime: Callable[[Nginx, str], None] | None = None) -> None:
    """Two nodes share one Memcached; node B's marker GETs can be made to
    fail. Node A primes the "en" and "de" variants, B warms "en" only, then A
    PURGEs, which on Memcached only advances the generation: the old objects
    stay in L2. B's next warm "en" hit makes the one marker check of this
    interval, and that check fails. `body` then runs inside the same interval,
    in which every other warm hit is throttled. `prime` runs on B before the
    PURGE and stores one more variant of the URI; `directives` are for B only
    (see _l3_node()).

    /mc/ has the default cache_turbo_vary_marker_revalidate of 2 seconds."""
    interval = 2.0
    variant_uri = f"/mc/{slug}"
    uri = f"{variant_uri}?v=al"
    marker = l2_key(f"{variant_uri}\x1fvarymark", prefix="mc:")
    old: dict[str, bytes] = {}

    for lang in ("en", "de"):
        status, old[lang], headers = fetch(ng.port, uri,
                                           {"Accept-Language": lang})
        assert status == 200 and "x-cache" not in headers, headers
        obj = l2_key(f"{variant_uri}\x1fgen=0\x1flang2={lang}", prefix="mc:")
        assert wait_for(lambda key=obj: mc.exists(key)), \
            f"A's {lang} variant never reached L2"
    assert wait_for(lambda: (mc.get(marker) or b"")[-1:] == b"\x00"), \
        "A's marker never reached L2"

    with _l3_node(ng, mc, slug, directives) as (b, proxy):
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "en"})
        assert status == 200 and got == old["en"], headers
        assert headers.get("x-cache") == "HIT", headers
        if prime is not None:
            prime(b, uri)
            _wait_marker_writes(proxy, marker, 1)

        log_start = _errlog_window_start(ng)
        status, reply, _ = fetch_raw(ng.port, uri, method="PURGE")
        assert status == 200 and json.loads(reply)["purged"] == 1, reply
        assert wait_for(lambda: (mc.get(marker) or b"")[-1:] == b"\x01"), (
            "A's PURGE did not advance the shared generation: "
            f"marker={mc.get(marker)!r}, B's marker writes="
            f"{proxy.sets.count(marker)}, A's log since the PURGE:\n"
            + _module_log_tail(ng, log_start))

        # The marker age is counted in whole seconds, so one extra second.
        time.sleep(interval + 1.1)
        proxy.fail_keys.add(marker)
        proxy.gets.clear()
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "en"})
        assert status == 200 and got == old["en"], headers
        assert headers.get("x-cache") == "HIT", headers
        assert [key for _, key in proxy.gets] == [marker], \
            f"B's marker was not due for exactly one check: {proxy.gets}"
        checked = proxy.gets[0][0]

        # Throttle proof: another warm hit now sends no marker GET.
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "en"})
        assert got == old["en"] and headers.get("x-cache") == "HIT", headers
        assert len(proxy.gets) == 1, f"no throttled interval: {proxy.gets}"

        proxy.gets.clear()
        body(b, proxy, uri, old)
        assert time.monotonic() - checked < interval, \
            "inconclusive: the requests did not fit in one interval"
        assert proxy.gets and proxy.gets[0][1] == marker, (
            "a request not answered from a fresh L1 object trusted the "
            f"resident generation without its own marker check: {proxy.gets}")
    drain_origin(origin)


def test_L3_throttled_miss_does_not_revive_purged_object(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """While marker checks fail, a throttled request whose variant is not in
    L1 must not fetch the purged object from L2 under the old generation."""
    def body(b: Nginx, proxy: _MarkerFaultMemcached, uri: str,
             old: dict[str, bytes]) -> None:
        before = origin.hits_for("/l3revive?v=al")
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "de"})
        assert status == 200
        assert got != old["de"], (
            f"B revived the purged variant from L2: {headers} {proxy.gets}")
        assert origin.hits_for("/l3revive?v=al") == before + 1

    _l3_purge_during_failed_check(ng, origin, mc, "l3revive", body)


def test_L3_throttled_miss_does_not_undo_peer_purge(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """After a failed marker check has healed, a throttled request that
    misses L1 and L2 stores a new variant. It must learn the purged
    generation first; otherwise its store writes the old marker back over the
    peer's and the PURGE is lost."""
    variant_uri = "/mc/l3undo"
    marker = l2_key(f"{variant_uri}\x1fvarymark", prefix="mc:")
    stored = {l2_key(f"{variant_uri}\x1fgen={gen}\x1flang2=fr", prefix="mc:")
              for gen in (0, 1)}

    def body(b: Nginx, proxy: _MarkerFaultMemcached, uri: str,
             old: dict[str, bytes]) -> None:
        proxy.fail_keys.clear()
        proxy.sets.clear()
        status, _, headers = fetch(b.port, uri, {"Accept-Language": "fr"})
        assert status == 200 and "x-cache" not in headers, headers
        assert wait_for(lambda: marker in proxy.sets
                        and stored & set(proxy.sets)), \
            f"B's new variant and marker never reached L2: {proxy.sets}"
        assert (mc.get(marker) or b"")[-1:] == b"\x01", \
            "B wrote the old generation over the peer's PURGE"
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "en"})
        assert status == 200 and got != old["en"], (
            f"B still serves the purged variant: {headers}")

    _l3_purge_during_failed_check(ng, origin, mc, "l3undo", body)


def test_L3_stale_hit_does_not_undo_peer_purge(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """After a failed marker check has healed, a throttled hit on a STALE L1
    object must learn the purged generation first. Served as it is, it starts
    a refresh that writes the old marker back over the peer's, and the purged
    objects still in L2 are live again.

    B keeps "fr" fresh for 1s and stale for 7s more, with a beta that makes
    every hit from the third second on start the refresh. A twin URI that B
    fetched later and nobody purged proves that this point was reached."""
    variant_uri = "/mc/l3stale"
    twin = "/mc/l3staletwin?v=al"
    marker = l2_key(f"{variant_uri}\x1fvarymark", prefix="mc:")
    stored = {l2_key(f"{variant_uri}\x1fgen={gen}\x1flang2=fr", prefix="mc:")
              for gen in (0, 1)}
    hdr = {"Accept-Language": "fr"}

    def prime(b: Nginx, uri: str) -> None:
        for path in (uri, twin):
            status, _, headers = fetch(b.port, path, hdr)
            assert status == 200 and "x-cache" not in headers, headers
            status, _, headers = fetch(b.port, path, hdr)
            assert headers.get("x-cache") == "HIT", headers

    def body(b: Nginx, proxy: _MarkerFaultMemcached, uri: str,
             old: dict[str, bytes]) -> None:
        proxy.fail_keys.clear()
        before = origin.hits_for("/l3staletwin")
        status, _, headers = fetch(b.port, twin, hdr)
        assert status == 200 and headers.get("x-cache") == "STALE", (
            f"inconclusive: B's object is not stale: {headers}")
        assert wait_for(lambda: origin.hits_for("/l3staletwin") == before + 1), \
            "inconclusive: a stale hit did not start a refresh"

        proxy.gets.clear()
        proxy.sets.clear()
        status, _, headers = fetch(b.port, uri, hdr)
        assert status == 200
        assert wait_for(lambda: marker in proxy.sets
                        and stored & set(proxy.sets)), \
            f"B's refetched variant never reached L2: {proxy.sets}"
        assert (mc.get(marker) or b"")[-1:] == b"\x01", (
            "a stale hit wrote the old generation over the peer's PURGE: "
            f"{headers}")
        status, got, headers = fetch(b.port, uri, {"Accept-Language": "en"})
        assert status == 200 and got != old["en"], (
            f"B still serves the purged variant: {headers}")

    _l3_purge_during_failed_check(
        ng, origin, mc, "l3stale", body,
        "cache_turbo_valid 1s; cache_turbo_stale_mult 8; "
        "cache_turbo_beta 5000;", prime)


def test_L3_refused_fresh_object_checks_its_own_marker(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A fresh L1 object that may not answer this request sends it on to L2 or
    the origin, so it is no reason to skip the marker check. Each case: one
    failed check, one throttled warm hit, then the refused request, which must
    send its own marker GET."""
    lang = {"Accept-Language": "en"}
    both = {"Accept-Encoding": "br, gzip"}
    cases: tuple[tuple[str, str, dict[str, str], dict[str, str]], ...] = (
        ("l3refuse-head?v=al", "HEAD", lang, lang),
        ("l3refuse-auth?v=al", "GET", lang, lang | {"Authorization": "x"}),
        ("l3refuse-age?v=al", "GET", lang, lang | {"Cache-Control": "max-age=1"}),
        # Stored as gzip in the "br" class: the second client reads that class
        # but does not accept gzip.
        ("l3refuse-precompressed", "GET", both, {"Accept-Encoding": "br"}),
    )
    shared = "l3refuse-ccpublic?v=al"
    shared_marker = l2_key("/mc/l3refuse-ccpublic\x1fvarymark", prefix="mc:")
    with _l3_node(ng, mc, "l3refuse",
                  "cache_turbo_valid 30s; cache_turbo_store_head on; "
                  "cache_turbo_min_uses 2; "
                  "cache_turbo_serve_authorized on; "
                  "cache_turbo_key_encoded_origin on;") as (b, proxy):
        def warm(path: str, method: str, headers: dict[str, str]) -> bool:
            status, _, got = fetch(b.port, f"/mc/{path}", headers, method)
            assert status == 200, status
            return bool(got.get("x-cache") == "HIT")

        for path, method, first in [
                *(case[:3] for case in cases), (shared, "GET", lang)]:
            assert not warm(path, method, first), path
            assert wait_for(lambda p=path, m=method, h=first: warm(p, m, h)), \
                f"{path} never became a HIT"

        time.sleep(3.1)
        proxy.fail_keys.add(shared_marker)
        for path, method, first, refused in cases:
            marker = l2_key(f"/mc/{path.partition('?')[0]}\x1fvarymark",
                            prefix="mc:")
            proxy.fail_keys.add(marker)
            proxy.gets.clear()

            def checks(key: str = marker) -> int:
                return sum(got == key for _, got in proxy.gets)

            start = time.monotonic()
            assert warm(path, method, first) and checks() == 1, \
                f"{path}: the marker was not due: {proxy.gets}"
            assert warm(path, method, first) and checks() == 1, \
                f"{path}: no throttled interval: {proxy.gets}"
            assert not warm(path, "GET", refused), f"{path}: not refused"
            assert time.monotonic() - start < 2.0, "inconclusive: too slow"
            assert checks() == 2, (
                f"{path}: refused request trusted the resident generation "
                f"without its own marker check: {proxy.gets}")

        # The other way round: credentials that may read this object do not
        # make it refused, so the hit stays throttled.
        proxy.gets.clear()
        start = time.monotonic()
        assert warm(shared, "GET", lang) and warm(
            shared, "GET", lang | {"Authorization": "x"}), "not a HIT"
        assert time.monotonic() - start < 2.0, "inconclusive: too slow"
        assert len(proxy.gets) == 1, \
            f"a credentialed HIT made its own marker check: {proxy.gets}"

        # A variant that was asked for once has a counter node (min_uses 2) and
        # no object, so the second request is a miss with its own check too.
        for count in (2, 3):
            assert not warm(shared, "GET", {"Accept-Language": "de"}), "a HIT"
            assert sum(key == shared_marker for _, key in proxy.gets) == count, \
                f"a miss made no marker check of its own: {proxy.gets}"
        assert time.monotonic() - start < 2.0, "inconclusive: too slow"
    drain_origin(origin)


# gettimeofday() plus the offset in the mapped file; CLOCK_MONOTONIC is real.
_L3_CLOCK_SHIM = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/time.h>

static volatile long *off;

__attribute__((constructor)) static void init(void)
{
    int fd = open(getenv("L3_CLOCK_FILE"), O_RDONLY);
    void *p = mmap(0, sizeof(long), PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) abort();
    off = p;
}

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
    static int (*real)(struct timeval *, void *);
    if (!real) *(void **) &real = dlsym(RTLD_NEXT, "gettimeofday");
    int rc = real(tv, tz);
    if (off) tv->tv_sec += *off;
    return rc;
}
"""


def _l3_clock(ng: Nginx, slug: str
              ) -> tuple[dict[str, str], Callable[[int], None]]:
    """The environment for a node whose wall clock can be moved, and the
    function that sets its offset in seconds."""
    work = ng.root.parent / f"{slug}-shim"
    work.mkdir()
    (work / "shim.c").write_text(_L3_CLOCK_SHIM, encoding="ascii")
    subprocess.run(["cc", "-shared", "-fPIC", "-o", str(work / "shim.so"),
                    str(work / "shim.c"), "-ldl"], check=True, timeout=60)
    offset = work / "offset"
    offset.write_bytes(bytes(8))

    def step(seconds: int) -> None:
        with offset.open("r+b") as out:
            out.write(seconds.to_bytes(8, "little", signed=True))

    preload = " ".join(filter(None, (os.environ.get("LD_PRELOAD"),
                                     str(work / "shim.so"))))
    return {"LD_PRELOAD": preload, "L3_CLOCK_FILE": str(offset)}, step


def _l3_checked_after_clock_step(
        ng: Nginx, origin: Origin, mc: MemcachedServer, slug: str,
        back: int, interval: float, directives: str = "") -> None:
    """The wall clock steps back `back` seconds, so B's resident marker is
    dated in the future. B must count one interval from the first request that
    sees it and then check."""
    uri = f"/mc/{slug}?v=al"
    marker = l2_key(f"/mc/{slug}\x1fvarymark", prefix="mc:")
    hdr = {"Accept-Language": "en"}
    env, step = _l3_clock(ng, slug)

    status, old, _ = fetch(ng.port, uri, hdr)
    assert status == 200
    assert wait_for(lambda: mc.exists(marker)), "A's marker never reached L2"
    with _l3_node(ng, mc, slug, directives, env=env) as (b, proxy):
        stored = time.monotonic()
        assert fetch(b.port, uri, hdr)[1] == old
        status, reply, _ = fetch_raw(ng.port, uri, method="PURGE")
        assert status == 200 and json.loads(reply)["purged"] == 1, reply
        step(-back)

        proxy.gets.clear()
        start = time.monotonic()
        # A slower start would age a marker 3s ahead past a 5s interval, and
        # the check below would no longer depend on the recorded first sight.
        assert start - stored < 1.5, "inconclusive: too slow"
        for _ in range(5):
            status, got, headers = fetch(b.port, uri, hdr)
            assert got == old and headers.get("x-cache") == "HIT", headers
        assert time.monotonic() - start < interval, "inconclusive: too slow"
        assert not proxy.gets, f"checked on first sight: {proxy.gets}"

        time.sleep(max(0.0, start + interval + 0.3 - time.monotonic()))
        status, got, headers = fetch(b.port, uri, hdr)
        assert [key for _, key in proxy.gets][:1] == [marker], \
            f"no marker check one interval after the clock step: {proxy.gets}"
        assert status == 200 and got != old, (
            f"B still serves the purged variant: {headers}")
    drain_origin(origin)


def test_L3_future_dated_marker_is_checked_after_one_interval(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A step of 30s, far more than the interval: the age is unknown until long
    after the check is due, so waiting for the clock to catch up is too late.
    """
    _l3_checked_after_clock_step(ng, origin, mc, "l3clock", 30, 2.0)


def test_L3_small_clock_step_is_checked_after_one_interval(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A step of 3s, less than the 5s interval: the clock has caught up when
    the check is due and the marker looks young again. The recorded first sight
    still counts; restarting from the marker's age would nearly double the
    interval."""
    _l3_checked_after_clock_step(
        ng, origin, mc, "l3smallstep", 3, 5.0,
        "cache_turbo_valid 30s; cache_turbo_vary_marker_revalidate 5;")


def test_L3_overlapping_hits_share_one_marker_check(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Warm hits that arrive while the due marker GET is still unanswered are
    served from L1 and send no GET of their own."""
    interval = 2.0
    uri = "/mc/l3overlap?v=al"
    marker = l2_key("/mc/l3overlap\x1fvarymark", prefix="mc:")
    hdr = {"Accept-Language": "en"}

    status, old, _ = fetch(ng.port, uri, hdr)
    assert status == 200
    assert wait_for(lambda: mc.exists(marker)), "A's marker never reached L2"
    with _l3_node(ng, mc, "l3overlap", timeout="10s") as (b, proxy):
        assert fetch(b.port, uri, hdr)[1] == old
        # The marker age is counted in whole seconds, so one extra second.
        time.sleep(interval + 1.1)

        def checks() -> int:
            return sum(key == marker for _, key in proxy.gets)

        replies: list[tuple[int, bytes, str]] = []
        first_reply: list[tuple[int, bytes, str]] = []

        def one(out: list[tuple[int, bytes, str]]) -> None:
            status, got, headers = fetch(b.port, uri, hdr)
            out.append((status, got, headers.get("x-cache", "")))

        proxy.gets.clear()
        proxy.hold_keys.add(marker)
        first = threading.Thread(target=one, args=(first_reply,))
        others = [threading.Thread(target=one, args=(replies,))
                  for _ in range(20)]
        try:
            first.start()
            assert wait_for(lambda: checks() == 1), f"no check: {proxy.gets}"
            start = time.monotonic()
            for thread in others:
                thread.start()
            for thread in others:
                thread.join(8)
            assert time.monotonic() - start < 0.8 * interval, \
                "inconclusive: too slow, or a hit waited for the held GET"
            assert first.is_alive(), "the marker GET was not held open"
            assert checks() == 1, f"overlapping hits checked too: {proxy.gets}"
            assert replies == [(200, old, "HIT")] * 20, replies
        finally:
            proxy.release.set()
        first.join(8)
        assert not first.is_alive(), "the first request did not finish"
        assert len(first_reply) == 1 and first_reply[0][:2] == (200, old), \
            f"first request: {first_reply}"
    drain_origin(origin)


def test_L3_future_dated_marker_is_no_excuse_for_a_miss(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Only a request answered from a fresh L1 object may put off the check of
    a marker dated in the future. When the first request that sees it is a
    miss or a stale hit, it must learn a peer's PURGE itself.

    B's clock runs +7s and then +2s: "fr", stored first, is stale by then (1s
    fresh, 7s more stale) and the marker, rewritten by "nl", is 5s ahead."""
    cases = (("l3aheadmiss", "de"), ("l3aheadstale", "fr"),
             ("l3aheadfail", "de"))
    env, step = _l3_clock(ng, "l3ahead")

    def get(port: int, slug: str, lang: str) -> tuple[bytes, str]:
        status, got, headers = fetch(port, f"/mc/{slug}?v=al",
                                     {"Accept-Language": lang})
        assert status == 200, status
        return got, headers.get("x-cache", "")

    def marker(slug: str) -> str:
        return l2_key(f"/mc/{slug}\x1fvarymark", prefix="mc:")

    old = {slug: get(ng.port, slug, "de")[0] for slug, _ in cases}
    for slug in old:
        obj = l2_key(f"/mc/{slug}\x1fgen=0\x1flang2=de", prefix="mc:")
        assert wait_for(lambda key=obj: mc.exists(key)), \
            "A's variant never reached L2"
    with _l3_node(ng, mc, "l3ahead",
                  "cache_turbo_valid 1s; cache_turbo_stale_mult 8;",
                  env=env) as (b, proxy):
        old["l3aheadstale"] = get(b.port, "l3aheadstale", "fr")[0]
        _wait_marker_writes(proxy, marker("l3aheadstale"), 1)
        step(7)
        for slug in old:
            get(b.port, slug, "nl")
            assert wait_for(lambda s=slug: get(b.port, s, "nl")[1] == "HIT"), \
                f"{slug}: B never stored its variant"
            _wait_marker_writes(proxy, marker(slug),
                                2 if slug == "l3aheadstale" else 1)
        start = time.monotonic()
        for slug in old:
            status, reply, _ = fetch_raw(ng.port, f"/mc/{slug}?v=al",
                                         method="PURGE")
            assert status == 200 and json.loads(reply)["purged"] == 1, reply
            assert wait_for(lambda s=slug: (mc.get(marker(s)) or b"")[-1:]
                            == b"\x01"), "A's PURGE did not reach L2"
        step(2)

        proxy.fail_keys.add(marker("l3aheadfail"))
        for slug, lang in cases:
            proxy.gets.clear()
            got, state = get(b.port, slug, lang)
            assert [key for _, key in proxy.gets][:1] == [marker(slug)], (
                f"{slug}: a request not answered from a fresh L1 object made "
                f"no marker check: {state!r} {proxy.gets}")
            if slug != "l3aheadfail":
                assert got != old[slug], f"{slug}: got the purged variant"

        # The failed check of the last case is this interval's attempt.
        proxy.gets.clear()
        assert get(b.port, "l3aheadfail", "nl")[1] == "HIT"
        assert not proxy.gets, f"the first sight was not recorded: {proxy.gets}"
        assert time.monotonic() - start < 2.0, "inconclusive: too slow"
    drain_origin(origin)


def test_L3_unsent_marker_check_does_not_throttle(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A due hit whose marker GET is not sent, because the L2 server refuses
    connections or is in connect backoff, must not use up the interval: the
    first hit after the backoff sends its own GET. The same holds for a marker
    dated in the future, which must not count as seen for the first time."""
    interval = 5.0
    backoff = 2.0
    ahead, plain = "l3unsentahead", "l3unsent"
    env, step = _l3_clock(ng, "l3unsent")

    with _l3_node(ng, mc, "l3unsent",
                  "cache_turbo_valid 30s; "
                  f"cache_turbo_vary_marker_revalidate {interval:.0f};",
                  env=env) as (b, proxy):
        def warm(slug: str) -> bool:
            status, _, headers = fetch(b.port, f"/mc/{slug}?v=al",
                                       {"Accept-Language": "en"})
            assert status == 200, status
            return bool(headers.get("x-cache") == "HIT")

        for slug, offset in ((ahead, 0), (plain, -30)):
            step(offset)
            assert not warm(slug), slug
            assert wait_for(lambda s=slug: warm(s)), f"{slug} is no HIT"
        proxy.gets.clear()
        assert warm(ahead) and not proxy.gets, \
            f"no first sight of a marker dated in the future: {proxy.gets}"
        time.sleep(interval + 1.1)

        proxy.stop()
        proxy.gets.clear()
        assert not warm("l3unsentcold"), "a HIT"
        claimed = time.monotonic()
        assert warm(ahead) and warm(plain), "a due hit was not served from L1"
        refused = time.monotonic()
        assert not proxy.gets, f"the L2 server was not down: {proxy.gets}"
        proxy.start()

        time.sleep(max(0.0, refused + backoff + 0.2 - time.monotonic()))
        for slug in (ahead, plain):
            proxy.gets.clear()
            assert warm(slug), slug
            # A check that finds the marker unchanged goes on to the object.
            assert [key for _, key in proxy.gets][:1] == [
                l2_key(f"/mc/{slug}\x1fvarymark", prefix="mc:")], (
                f"{slug}: a check that was never sent throttled this hit: "
                f"{proxy.gets}")
        assert time.monotonic() - claimed < interval, "inconclusive: too slow"
    drain_origin(origin)


def test_L3_marker_retry_coalesced(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """A warm marker whose L2 GET gets an error reply is checked once per
    cache_turbo_vary_marker_revalidate interval, again in the next interval,
    and recovers within one interval. The error is real: the marker key is
    turned into a list, so GET answers WRONGTYPE."""
    interval = 1.0
    min_requests = 10
    uri = "/c2revalidate/l3retry?v=al"
    hdr = {"Accept-Language": "en"}

    def warm(body: bytes) -> None:
        status, got, headers = fetch(ng.port, uri, hdr)
        assert status == 200 and got == body
        assert headers.get("x-cache") == "HIT", headers

    def sent() -> int:
        return int(_redis_get_calls(redis))

    try:
        status, body, _ = fetch(ng.port, uri, hdr)
        assert status == 200

        def markers() -> list[str]:
            # A marker: 36-byte L2 envelope, 92-byte blob header, [bits][gen].
            return [k for k in redis.cli("KEYS", "c2:*").split()
                    if redis.cli("TYPE", k).strip() == "string"
                    and redis.cli("STRLEN", k).strip() == "130"]

        assert wait_for(lambda: len(markers()) == 1), "no L2 marker"
        key = markers()[0]
        redis.cli("DEL", key)
        redis.cli("RPUSH", key, "x")
        time.sleep(interval + 1.1)

        redis.cli("CONFIG", "RESETSTAT")
        start = time.monotonic()
        warm(body)
        assert sent() == 1, "the marker had not aged: no check was sent"

        # Only requests that END inside the interval opened by that check say
        # anything about the throttle; too few of them is a failure, not a pass.
        inside = 0
        while time.monotonic() - start < 0.8 * interval:
            warm(body)
            count = sent()
            if time.monotonic() - start < 0.95 * interval:
                inside += 1
                assert count == 1, (
                    f"{count} marker GETs in one interval after {inside} "
                    "more warm requests")
        assert inside >= min_requests, (
            f"inconclusive: only {inside} warm requests fell in the interval")

        # The throttle must reopen after the interval, still failing.
        time.sleep(max(0.0, start + interval + 0.3 - time.monotonic()))
        warm(body)
        assert sent() == 2, f"no retry in the next interval: {sent()}"

        # Recovery control: a readable "gone" answer (a peer PURGE) must be
        # seen within one interval, so the variant is refetched.
        redis.cli("FLUSHDB")
        before = origin.hits_for("l3retry")
        start = time.monotonic()

        def refetched() -> bool:
            fetch(ng.port, uri, hdr)
            return origin.hits_for("l3retry") > before

        assert wait_for(refetched), "no recovery after the backend healed"
        assert time.monotonic() - start < interval + 0.7
    finally:
        drain_origin(origin)
        redis.cli("FLUSHDB")


class _HoldOrigin:
    """An origin whose pages vary on Accept-Language and never repeat a body.
    After hold(), GETs wait until release(); `arrived` counts all GETs.
    answer_no_store() lets only the GETs that wait now go, with a no-store."""

    def __init__(self) -> None:
        self.arrived = 0
        self._no_store = 0
        self._gate = threading.Event()
        self._gate.set()
        lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                with lock:
                    outer.arrived += 1
                    n = outer.arrived
                outer._gate.wait(15)
                lang = self.headers.get("Accept-Language", "")
                body = f"held-origin {n} {lang}\n".encode()
                self.send_response(200)
                self.send_header("Vary", "Accept-Language")
                if n <= outer._no_store:
                    self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                       Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, args=(0.05,),
                         daemon=True).start()

    def hold(self) -> None:
        self._gate.clear()

    def release(self) -> None:
        self._gate.set()

    def answer_no_store(self) -> None:
        self._no_store = self.arrived
        self._gate.set()
        self._gate.clear()

    def stop(self) -> None:
        self.release()
        self._server.shutdown()
        self._server.server_close()


# Fresh for 1s, then stale for 7s more, and every stale hit may refresh.
_GEN_SHORT = ("cache_turbo_valid 1s; cache_turbo_stale_mult 8; "
              "cache_turbo_beta 5000; cache_turbo_bypass $arg_nocache;")


def _gen_get(node: Nginx, uri: str, lang: str,
             **extra: str) -> tuple[str, str | None]:
    if lang:
        extra["Accept-Language"] = lang
    status, body, headers = fetch(node.port, uri, extra)
    assert status == 200, (uri, lang, status)
    return body, headers.get("x-cache")


def _gen_purge(node: Nginx, uri: str) -> None:
    status, reply, _ = fetch_raw(node.port, uri, method="PURGE")
    assert status == 200 and json.loads(reply)["purged"] == 1, reply


def _gen_marker(mc: MemcachedServer, uri: str) -> bytes:
    """The shared auto-Vary marker of `uri`; its last byte is the purge
    generation."""
    path = uri.partition("?")[0]
    return mc.get(l2_key(f"{path}\x1fvarymark", prefix="mc:")) or b""


def _gen_refresh(node: Nginx, uri: str, lang: str, seen: str) -> str:
    """Send hits for a second after `seen` went stale, until a refreshed body
    is served. Returns that body."""
    time.sleep(1.2)
    deadline = time.monotonic() + 1.0
    stale = 0
    while time.monotonic() < deadline:
        stale += _gen_get(node, uri, lang)[1] == "STALE"
        time.sleep(0.02)
    assert stale, "inconclusive: no stale hit, so no refresh"
    got: list[str] = []

    def refreshed() -> bool:
        got.append(_gen_get(node, uri, lang)[0])
        return got[-1] != seen

    assert wait_for(refreshed), "inconclusive: no refresh was stored"
    return got[-1]


def test_gen_refresh_keeps_shared_purge_generation(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Node A purges, node B takes the new generation over, refetches and
    refreshes in the background. The refresh must store under the purge's
    generation: writing an older one to the shared marker makes the purged
    objects still in Memcached live again for a node without a copy."""
    uri = "/mc/genshared?v=al"
    old = {lang: _gen_get(ng, uri, lang)[0] for lang in ("en", "de")}
    obj = l2_key("/mc/genshared\x1fgen=0\x1flang2=de", prefix="mc:")
    assert wait_for(lambda: mc.exists(obj) and _gen_marker(mc, uri) != b"")

    with _l3_node(ng, mc, "genshared", _GEN_SHORT) as (b, _):
        assert _gen_get(b, uri, "en")[0] == old["en"], "B did not fill from L2"
        _gen_purge(ng, uri)
        assert wait_for(lambda: _gen_marker(mc, uri)[-1:] == b"\x01")

        # B learns of the purge at its next marker check, then refetches.
        assert wait_for(lambda: _gen_get(b, uri, "en")[0] != old["en"], 8), \
            "B never took the peer's PURGE over"
        _gen_refresh(b, uri, "en", _gen_get(b, uri, "en")[0])
        assert mc.exists(obj), "inconclusive: the purged object left L2"
        gen = _gen_marker(mc, uri)[-1:]

        c = _spawn_node(ng, "server-genshared-c",
                        PORT_OFFSETS["l2_memcached_cold_purger"])
        try:
            got, cache = _gen_get(c, uri, "de")
            assert got != old["de"], \
                f"a node without a copy got the purged page ({cache}, {gen!r})"
            assert gen == b"\x01", f"the refresh changed the generation: {gen!r}"
            c.stop()
            c.assert_clean_logs()
        finally:
            c.stop()
    drain_origin(origin)


def test_gen_refresh_keeps_local_purge_generation(
        ng: Nginx, origin: Origin) -> None:
    """The same without L2: after a purge, a refetch and a refresh of one
    variant, another variant from before the purge must not be served."""
    uri = "/genl1/refresh?v=al"
    old = {lang: _gen_get(ng, uri, lang)[0] for lang in ("en", "de")}
    _gen_purge(ng, uri)
    seen = _gen_get(ng, uri, "en")[0]
    assert seen != old["en"], "the PURGE itself did not work"
    _gen_refresh(ng, uri, "en", seen)
    got, cache = _gen_get(ng, uri, "de")
    assert got != old["de"], f"the refresh undid the PURGE ({cache})"
    drain_origin(origin)


def test_gen_purge_during_refresh_wins(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A PURGE while a refresh waits at the origin. The refresh belongs to the
    generation before the PURGE, so neither its object nor its marker may be
    stored, with and without L2. That is a normal race and logs no warning."""
    held = _HoldOrigin()
    try:
        with _l3_node(ng, mc, "genheld", _GEN_SHORT,
                      origin_port=held.port) as (b, _):
            for uri in ("/mc/genheld", "/genl1/held"):
                old = {lang: _gen_get(b, uri, lang)[0] for lang in ("en", "de")}
                assert _gen_get(b, uri, "en")[0] == old["en"], "not cached"
                time.sleep(1.2)

                before = held.arrived
                done = _gen_refreshes_done(b)
                held.hold()
                assert wait_for(lambda u=uri, n=before: (
                    _gen_get(b, u, "en")[1] == "STALE"
                    and held.arrived > n)), "no refresh reached the origin"
                assert held.arrived == before + 1
                _gen_purge(b, uri)
                held.release()
                assert wait_for(
                    lambda n=done: _gen_refreshes_done(b) == n + 1), \
                    "the held refresh never finished"

                refreshed = f"held-origin {before + 1} en\n"
                got, cache = _gen_get(b, uri, "en")
                assert got not in (old["en"], refreshed), (
                    f"{uri}: a page from before the PURGE was served "
                    f"({cache}): {got!r}")
                got, cache = _gen_get(b, uri, "de")
                assert got != old["de"], (
                    f"{uri}: the refresh undid the PURGE ({cache}): {got!r}")
                if uri.startswith("/mc/"):
                    assert _gen_marker(mc, uri)[-1:] == b"\x01", \
                        "the refresh changed the shared generation"
            log = (b.root / "logs" / "error.log").read_text(errors="replace")
            noise = [ln for ln in log.splitlines()
                     if "[warn]" in ln and "gen" in ln and "marker" in ln]
            assert not noise, noise
    finally:
        held.stop()
    drain_origin(origin)


@contextlib.contextmanager
def _gen_crowd(node: Nginx, held: _HoldOrigin, uri: str,
               size: int = 20, refused: int = 0,
               ) -> Iterator[list[tuple[int, str, dict[str, str]]]]:
    """`size` visitors ask for the uncached "en" variant of `uri` while the
    origin holds its answers, so one fetches and the others wait. Yields the
    list their answers go to; on exit the origin answers and all are joined.
    `refused` of them must have a 503, the others the page."""
    _gen_get(node, uri, "de")
    before = held.arrived
    held.hold()
    replies: list[tuple[int, str, dict[str, str]]] = []

    def visit() -> None:
        replies.append(fetch(node.port, uri, {"Accept-Language": "en"},
                             timeout=15))

    crowd = [threading.Thread(target=visit) for _ in range(size)]
    waits = _admin_stat(node, "lock_waits")
    for visitor in crowd:
        visitor.start()
    try:
        assert wait_for(lambda: (
            held.arrived == before + 1
            and _admin_stat(node, "lock_waits") == waits + size - 1)), (
            "inconclusive: the visitors did not wait for one fetch")
        yield replies
    finally:
        held.release()
        for visitor in crowd:
            visitor.join(20)
    assert sorted(r[0] for r in replies) \
        == [200] * (size - refused) + [503] * refused, replies


def _gen_crowd_purges(ng: Nginx, mc: MemcachedServer, tag: str,
                      purges: tuple[float, ...]) -> None:
    """20 visitors wait for one slow fetch when the page is purged, at each of
    the times `purges` (seconds). An answer to a purged fetch is not stored, so
    every PURGE costs one more fetch. The count is taken 1.5s after the last
    PURGE: the wait before it is over by then, the new one (2s) is not."""
    held = _HoldOrigin()
    try:
        with _l3_node(ng, mc, tag, "cache_turbo_valid 30s; "
                      "cache_turbo_lock_timeout 2s;",
                      origin_port=held.port) as (b, _):
            for uri in (f"/mc/{tag}", f"/genl1/{tag}"):
                before = held.arrived + 1
                want = 1 + len(purges)
                with _gen_crowd(b, held, uri) as replies:
                    start = time.monotonic()
                    for i, at in enumerate(purges):
                        time.sleep(max(0.0, start + at - time.monotonic()))
                        _gen_purge(b, uri)
                        assert wait_for(
                            lambda n=before + 2 + i: held.arrived >= n), \
                            f"{uri}: no new fetch after the PURGE at {at}s"
                    time.sleep(max(0.0, start + purges[-1] + 1.5
                                   - time.monotonic()))
                    late = time.monotonic() - start - purges[-1]
                    assert late < 1.9, f"inconclusive: checked {late}s after"
                    assert held.arrived == before + want, (
                        f"{uri}: {held.arrived - before} origin fetches")
                assert held.arrived == before + want, (
                    f"{uri}: {held.arrived - before} origin fetches")
                got = [r[1] for r in replies]
                for i in range(1, want):
                    old = f"held-origin {before + i} en\n"
                    assert got.count(old) <= 1, (
                        f"{uri}: visitors got a page from before a PURGE")
    finally:
        held.stop()


def test_gen_purge_keeps_waiting_crowd_off_origin(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """The fetch that starts after a PURGE gets the full
    cache_turbo_lock_timeout: the waiting visitors must not go to the origin
    together when the time of their first wait is over."""
    _gen_crowd_purges(ng, mc, "gencrowd", (1.0,))
    drain_origin(origin)


def test_gen_second_purge_keeps_waiting_crowd_off_origin(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """The same for the fetch after a second PURGE during one wait."""
    _gen_crowd_purges(ng, mc, "gencrowd2", (1.5, 3.0))
    drain_origin(origin)


def test_gen_repeated_purge_wait_has_a_limit(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """20 visitors and PURGEs at 1.5s, 3s, 4.5s, 6s and 7.5s. Every PURGE lets
    one waiting visitor fetch and starts the 2s wait of the others again, but
    the whole wait ends after four times cache_turbo_lock_timeout, at 8s. The
    last fetch still runs then, so the visitors that are left get a 503: one
    fetch per PURGE plus the first one, never the whole crowd.

    On the second URI the last fetch ends without a page to store at 7.7s. One
    visitor takes it over, so that is one fetch more, and the others get the
    503."""
    held = _HoldOrigin()
    purges = (1.5, 3.0, 4.5, 6.0, 7.5)
    try:
        with _l3_node(ng, mc, "genlimit", "cache_turbo_valid 30s; "
                      "cache_turbo_lock_timeout 2s;",
                      origin_port=held.port) as (b, _):
            for uri, ended in (("/mc/genlimit", False),
                               ("/genl1/genlimit", True)):
                before = held.arrived + 1
                want = 1 + len(purges) + ended
                with _gen_crowd(b, held, uri, refused=20 - want) as replies:
                    start = time.monotonic()
                    for i, at in enumerate(purges):
                        time.sleep(max(0.0, start + at - time.monotonic()))
                        assert held.arrived == before + 1 + i, (
                            f"{uri}: {held.arrived - before} origin fetches "
                            f"at {at}s: a PURGE did not start the wait again")
                        _gen_purge(b, uri)
                        assert wait_for(
                            lambda n=before + 2 + i: held.arrived >= n), \
                            f"{uri}: no new fetch after the PURGE at {at}s"
                    if ended:
                        time.sleep(max(0.0, start + 7.7 - time.monotonic()))
                        held.answer_no_store()
                    time.sleep(max(0.0, start + 8.7 - time.monotonic()))
                    late = time.monotonic() - start
                    assert late < 9.3, f"inconclusive: checked after {late}s"
                    assert held.arrived == before + want, (
                        f"{uri}: {held.arrived - before} origin fetches "
                        f"after 8.7s, not {want}")
                    refused = [r for r in replies if r[0] == 503]
                    assert len(refused) == 20 - want, (
                        f"{uri}: {len(refused)} visitors were refused after "
                        "8.7s: the wait does not end at four times "
                        "cache_turbo_lock_timeout")
                    for _, _, headers in refused:
                        assert (headers.get("x-cache"),
                                headers.get("retry-after")) \
                            == ("LOCK-503", "30"), headers
                # The refused visitors left the last fetch and its claim alone.
                got, cache = _gen_get(b, uri, "en")
                assert (got, cache) == (
                    f"held-origin {before + want} en\n", "HIT"), (
                    f"{uri}: the last fetch was not stored ({cache}): {got!r}")
                assert held.arrived == before + want
    finally:
        held.stop()
    drain_origin(origin)


def _gen_refreshes_done(node: Nginx) -> int:
    return (_admin_stat(node, "refresh_successes")
            + _admin_stat(node, "refresh_failures"))


def _gen_store_without_lookup(ng: Nginx, origin: Origin, mc: MemcachedServer,
                              slug: str, query: str, **extra: str) -> None:
    """Purge, then let a request that skips the cache lookup store "en". Its
    store must keep the purge's generation, or the old "de" is back."""
    with _l3_node(ng, mc, slug, "cache_turbo_valid 30s; "
                  "cache_turbo_bypass $arg_nocache;") as (b, _):
        for path in (f"/mc/{slug}", f"/genl1/{slug}"):
            uri = f"{path}?v=al"
            old = {lang: _gen_get(b, uri, lang)[0] for lang in ("en", "de")}
            _gen_purge(b, uri)
            forced, cache = _gen_get(b, uri + query, "en", **extra)
            assert forced != old["en"] and cache != "HIT", cache
            got: list[tuple[str, str | None]] = []

            def served(u: str = uri, seen: list = got) -> bool:
                seen.append(_gen_get(b, u, "en"))
                return seen[-1][1] == "HIT"

            assert wait_for(served), f"{uri}: nothing was stored: {got[-1]}"
            assert got[0][0] == forced, (
                f"{uri}: the forced reload was not stored: {got[0]}")
            page, cache = _gen_get(b, uri, "de")
            assert page != old["de"], (
                f"{uri}: the forced reload undid the PURGE ({cache})")
            if path.startswith("/mc/"):
                assert _gen_marker(mc, uri)[-1:] == b"\x01", \
                    "the forced reload changed the shared generation"
    drain_origin(origin)


def test_gen_no_cache_request_keeps_purge_generation(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Purge, then "Cache-Control: no-cache"; see
    _gen_store_without_lookup()."""
    _gen_store_without_lookup(ng, origin, mc, "gennocache", "",
                              **{"Cache-Control": "no-cache"})


def test_gen_bypass_request_keeps_purge_generation(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Purge, then a cache_turbo_bypass request; see
    _gen_store_without_lookup()."""
    _gen_store_without_lookup(ng, origin, mc, "genbypass", "&nocache=1")


def test_gen_bypass_stale_store_keeps_purge_generation(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """A cache_turbo_bypass_stale_uri request always goes to the origin, but
    its page is stored for the breaker. After a PURGE that store must keep the
    new generation in the shared marker."""
    uri = "/mc/genbstale?v=al"
    with _l3_node(ng, mc, "genbstale", "cache_turbo_valid 30s; "
                  "cache_turbo_bypass_stale_uri /mc/genbstale;") as (b, proxy):
        old = _gen_get(b, uri, "en")[0]
        assert wait_for(lambda: _gen_marker(mc, uri)[-1:] == b"\x00"), \
            "inconclusive: the page was not stored"
        _gen_purge(b, uri)
        assert wait_for(lambda: _gen_marker(mc, uri)[-1:] == b"\x01")
        proxy.sets.clear()
        assert _gen_get(b, uri, "en")[0] != old
        marker = l2_key("/mc/genbstale\x1fvarymark", prefix="mc:")
        assert wait_for(lambda: marker in proxy.sets), \
            "inconclusive: the second page was not stored"
        assert _gen_marker(mc, uri)[-1:] == b"\x01", \
            "the store changed the shared generation"
    drain_origin(origin)


def _gen_purge_then_warm(ng: Nginx, origin: Origin,
                         slug: str) -> tuple[str, bytes]:
    """Store the page without a language and "de", purge, warm the page through
    the admin endpoint, which always asks without a language, and check that the
    warmed page is served. Returns the URI and the old "de"."""
    uri = f"/genl1/{slug}?v=al"
    old = {lang: _gen_get(ng, uri, lang)[0] for lang in ("", "de")}
    _gen_purge(ng, uri)
    hits = origin.hits_for(f"/{slug}?")
    stores = _admin_stat(ng, "stores")
    status, reply, _ = fetch(ng.port, f"/_cache?url={uri}", method="POST")
    assert status == 200 and json.loads(reply)["warmed"] == 1, reply
    assert wait_for(lambda: _admin_stat(ng, "stores") > stores), \
        "the warm was not stored"
    assert origin.hits_for(f"/{slug}?") == hits + 1
    got, cache = _gen_get(ng, uri, "")
    assert cache in ("HIT", "STALE") and got != old[""], (cache, got)
    return uri, old["de"]


def test_gen_warm_after_purge_is_served(ng: Nginx, origin: Origin) -> None:
    """Control: a page warmed after a PURGE is served from the cache."""
    _gen_purge_then_warm(ng, origin, "warmserved")
    drain_origin(origin)


def test_gen_warm_keeps_purge_generation(ng: Nginx, origin: Origin) -> None:
    """Warming one variant after a PURGE must not bring another back."""
    uri, old_de = _gen_purge_then_warm(ng, origin, "warmgen")
    got, cache = _gen_get(ng, uri, "de")
    assert got != old_de, f"the warm undid the PURGE ({cache})"
    drain_origin(origin)


def test_gen_refresh_without_purge_renews_marker(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """Control: with no PURGE, a refresh does write the shared marker again
    and leaves its generation at 0."""
    uri = "/mc/genrenew?v=al"
    with _l3_node(ng, mc, "genrenew", _GEN_SHORT) as (b, _):
        seen = _gen_get(b, uri, "en")[0]
        assert wait_for(lambda: _gen_marker(mc, uri) != b"")
        first = _gen_marker(mc, uri)
        _gen_refresh(b, uri, "en", seen)
        assert wait_for(lambda: _gen_marker(mc, uri) != first), \
            "the refresh did not renew the shared marker"
        assert _gen_marker(mc, uri)[-1:] == b"\x00"
    drain_origin(origin)


def test_gen_older_shared_marker_does_not_revive_purged(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """The shared marker is left older than this node's own, as when the
    PURGE's write to Memcached was lost. A marker check must keep the newer
    local generation: the older one makes a purged variant live again. The
    checked variant is one this node has not fetched again since the PURGE."""
    uri = "/mc/genolder?v=al"
    key = l2_key("/mc/genolder\x1fvarymark", prefix="mc:")
    obj = l2_key("/mc/genolder\x1fgen=0\x1flang2=de", prefix="mc:")
    directives = "cache_turbo_valid 30s; cache_turbo_vary_marker_revalidate 1;"
    with _l3_node(ng, mc, "genolder", directives) as (b, proxy):
        old = {lang: _gen_get(b, uri, lang)[0] for lang in ("en", "de")}
        assert wait_for(lambda: mc.exists(obj) and _gen_marker(mc, uri) != b"")
        first = _gen_marker(mc, uri)
        _gen_purge(b, uri)
        new = _gen_get(b, uri, "en")[0]
        assert new != old["en"], "the PURGE did not take on this node"
        assert wait_for(lambda: _gen_marker(mc, uri)[-1:] == b"\x01")
        assert mc.exists(obj), "inconclusive: the purged object left L2"
        reply = mc.command(b"set %s 0 0 %d\r\n%s\r\n"
                           % (key.encode(), len(first), first))
        assert reply == b"STORED\r\n", reply

        time.sleep(1.7)
        before = [k for _, k in proxy.gets].count(key)
        got = _gen_get(b, uri, "de")[0]
        assert [k for _, k in proxy.gets].count(key) > before, \
            "inconclusive: no marker check"
        assert got != old["de"], "the purged variant was served again"
    drain_origin(origin)


def test_cross_node_won_stale_body(ng: Nginx, origin: Origin,
                                   redis: RedisServer) -> None:
    """S231-PERF-BGSNAP: the cross-node lock-WINNER's background-update stale
    serve (ngx_http_cache_turbo_module.c, the `ctx->lock_done && (lock_result
    == NGX_OK || NGX_ERROR)` arm under `clcf->background_update`) now pins the
    shm blob instead of memcpy'ing the full body under the zone mutex. A single
    node with no contention wins the Redis SET NX PX lock uncontested on its
    first stale read, so that read is guaranteed to take the WON arm.

    Proves: (1) the served body is byte-exact -- a use-after-release or a
    pointer into freed/reused slab would show up here, not just as a crash;
    (2) the background refresh still lands and a later read sees the NEW
    generation, i.e. the entry is still evictable/replaceable afterward --
    a leaked reference from this arm would pin the OLD generation forever."""
    uri = "/lock2/won"
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    # nginx strips the /lock/ prefix before proxying, so the origin logs
    # "/won" -- hits_for() must scope on the slug that actually lands, same
    # as test_lock_redis_outage_fallback and test_lock_self_heal below.
    slug = "won"

    s0, body0, h0 = fetch(ng.port, uri)
    assert s0 == 200 and "x-cache" not in h0, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "prime never wrote L2"
    # Assert the prime's own origin contact landed, path-scoped, BEFORE the
    # stale read -- inferring it later from the global `hits` counter races
    # this async count against the stale-window sleep below: if the prime's
    # bump has not landed by the time `base` is snapshotted, `base` is off by
    # one and the WON-arm assertion after it can never resolve within its
    # 2.0s window (measured: every such failure has origin.hits == 1 at drain
    # time, every pass has 2 -- the missing contact is here, not in the
    # background-refresh arm the old failure message named).
    assert wait_for(lambda: origin.hits_for(slug) >= 1, timeout=2.0), \
        "prime phase never registered its own origin contact"

    # /lock2/ is cache_turbo_valid 2s. The prime's L1 store second s precedes
    # the L2 EXISTS observed above (L1 store before L2 SET), so fresh_until =
    # s+2 <= floor(t_obs)+2, and after sleeping 2.05s from t_obs ngx_time() >=
    # s+2: not fresh, i.e. STALE (an event-loop wakeup refreshes ngx_time; the
    # fixture sets no timer_resolution). Still << the 16s stale window.
    time.sleep(2.05)
    drain_origin(origin)                # absorb any stray async bg before counting
    base = origin.hits_for(slug)

    # Single node, uncontended: the first stale read wins the cross-node NX
    # lock and takes the WON arm (background_update default ON) -- serve
    # stale now, refresh in the background.
    s1, body1, h1 = fetch(ng.port, uri)
    assert s1 == 200, f"cross-node WON stale serve status {s1}"
    assert h1.get("x-cache") == "STALE", \
        f"expected STALE from the cross-node WON arm, got {h1.get('x-cache')}"
    assert body1 == body0, \
        f"cross-node WON stale serve returned a wrong body: " \
        f"{body1!r} != {body0!r}"

    # The background refresh reaches the origin and a later read is fresh.
    #
    # FLAKE-L2-PAIRWISE root cause: the refresh dice is PROBABILISTIC and runs
    # on 1-SECOND granularity (should_refresh(): now = ngx_time(), threshold =
    # elapsed/window * beta). With cache_turbo_valid 2s and a 2.5s sleep,
    # `elapsed` truncates to 0 or 1 depending on where the prime landed inside
    # its second. At elapsed == 0 the threshold is 0 and `dice < threshold` is
    # IMPOSSIBLE -- no beta value can make it fire, so the single read below
    # could never trigger a refresh and this assertion could not pass. Measured
    # on this box: forcing elapsed == 0 fails 3/5, forcing elapsed >= 1 passes
    # 8/8, and the unmodified 2.5s straddles the boundary at ~2 fails in 9.
    #
    # The fix is NOT a longer sleep (that is a timing band, and the stale
    # window's far end would eventually collide with valid*4). Each read rolls
    # its own dice, so keep reading through the stale window until one wins.
    # `x-cache` stays STALE for every one of these reads, so this cannot mask a
    # broken WON arm -- it only removes the single-read coin flip. A genuinely
    # dead background-refresh arm still fails here, just deterministically.
    def _refresh_fired() -> bool:
        if origin.hits_for(slug) > base:
            return True
        fetch(ng.port, uri)            # re-roll: each read rolls its own dice
        return origin.hits_for(slug) > base

    assert wait_for(_refresh_fired, timeout=2.0, interval=0.1), \
        f"cross-node WON arm never fired the background refresh " \
        f"[base={base} now={origin.hits_for(slug)} global={origin.hits} " \
        f"x_cache={h1.get('x-cache')!r}]"

    # HIT-window argument (CT-FLAKE-XNODE-HIT-WINDOW): freshness is
    # `ngx_time() < fresh_until`, fresh_until = (store second) + valid, on a
    # one-second clock. The refreshed generation stored at wall time t has
    # fresh_until = floor(t)+2 > t+1, so it reports x-cache HIT for >= 1s
    # whatever fraction of the second it landed in. At valid 1s that window was
    # floor(t)+1-t in (0,1], and when t sat at the end of a second it fell
    # below the 0.1s poll, leaving only STALE-with-new-body reads. The HIT
    # assertion is kept as is; STALE is NOT accepted.
    def _got_refreshed() -> bool:
        _, b, h = fetch(ng.port, uri)
        return b != body0 and h.get("x-cache") == "HIT"

    # wait_for() applies sanitizer_time_scale() internally -- unscaled (2.0s)
    # outside a sanitizer run, matching this call site's old raw deadline loop.
    assert wait_for(_got_refreshed, timeout=2.0, interval=0.1), \
        "stale entry never refreshed to a new generation"

    # No refcount leak: a subsequent read must see the NEW generation, proving
    # the node was genuinely overwritten and not pinned on the old blob.
    s2, body2, _h2 = fetch(ng.port, uri)
    assert s2 == 200 and body2 != body0, \
        "entry still serving the OLD generation after refresh -- possible " \
        "refcount leak from the cross-node WON pin"
    drain_origin(origin)   # v8: settle async bg refreshes before the next test


def test_lock_self_heal(ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """v4-2: a held cross-node lock (a peer mid-regen) makes other nodes serve
    stale without piling on origin; once the lock PX-expires (the peer 'died'
    before storing) a node re-acquires it and regenerates EXACTLY once. Uses the
    short-lock_ttl /lockh/ location so the node's own per-box L1 refresh lock
    (also lock_ttl) clears in step with the cross-node lock.

    NB: losing the NX still arms this node's local refresh_lock_until for
    lock_ttl, so the self-heal cannot fire until BOTH the peer's PX and this
    node's local lock have expired — the foreign PX is set a touch longer than
    lock_ttl so it is the gating one."""
    uri = "/lockh/heal"
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    s, _body_a, h = fetch(ng.port, uri)             # prime -> origin -> L1 + L2
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "prime never wrote L2"

    time.sleep(1.4)                                # now stale (fresh=1s)

    # A peer node 'holds' the regen lock (set now that the key is stale, PX 2000
    # > lock_ttl 1000), then crashes — the lock is freed only by PX expiry.
    redis.cli("SET", lock_key(uri), "peer-node", "PX", "2000")
    drain_origin(origin)           # absorb any stray async bg before counting
    base = origin.hits

    # Phase 1 — lock held by the peer: refresh attempts lose the NX, so reads
    # serve stale and origin is NOT hit. Short, well inside the 2s PX.
    for _ in range(6):
        s, _, _ = fetch(ng.port, uri)
        assert s == 200, f"stale read status {s}"
        time.sleep(0.05)
    assert origin.hits == base, \
        f"origin was hit while the lock was held by a peer ({origin.hits - base})"

    # Phase 2 — let the peer's lock PX-expire (and with it, past this node's own
    # 1s local lock), then read: a node self-heals by acquiring the freed NX and
    # regenerating exactly once. Still inside the 8s stale window.
    assert wait_for(lambda: redis.cli("EXISTS", lock_key(uri)) == "0",
                    timeout=4.0), "foreign lock never PX-expired"
    deadline = time.time() + 1.5
    heal_before = origin.hits_for("heal")
    while time.time() < deadline and origin.hits_for("heal") == heal_before:
        fetch(ng.port, uri)
        time.sleep(0.05)
    time.sleep(0.4)

    regens = origin.hits_for("heal") - heal_before
    if regens != 1:
        recent = [(round(t, 2), p) for t, p in origin._paths[-15:]]
        raise AssertionError(
            f"self-heal: want exactly 1 regen after lock expiry, got {regens}; "
            f"recent origin paths: {recent}")
    drain_origin(origin)       # v8: settle async bg refreshes before the next test


def test_lock_redis_outage_fallback(ng: Nginx, origin: Origin,
                                    redis: RedisServer) -> None:
    """Deferred enhancement: deterministic mid-flight Redis outage coverage for
    the lock NGX_ERROR fallback (ngx_http_cache_turbo_module.c ~3166-3206). When
    the cross-node SET NX PX lock channel itself fails (Redis down, not merely
    "peer holds the lock" == NGX_DECLINED), the module must NOT treat that the
    same as a peer holding the lock (which would serve stale forever with no
    regen) — it degrades to per-box single-flight and regenerates locally, since
    `ctx->lock_result == NGX_OK || ctx->lock_result == NGX_ERROR` both fall into
    the "we own the regen" branch, only NGX_DECLINED (genuine peer-holds) serves
    stale without regenerating.

    This is a REAL, distinct branch from test_lock_self_heal (which exercises a
    PEER holding a live lock that later PX-expires — NGX_DECLINED then NGX_OK).
    Here the lock channel never even completes: Redis is stopped between the
    prime and the stale read, so the NX attempt itself gets ECONNREFUSED
    (immediate, deterministic — no timeout hang, since this is a plain TCP
    connect failure, not a slow-loris). Uses /lock1/ (cache_turbo_lock off
    isolates the stale-path NX under test, same as test_multinode_lock).

    Readers are BARRIER-SYNCHRONISED and concurrent, which is what makes the
    single-flight claim provable. A sequential hammer loop could not: each fetch
    completes before the next begins, so even a COLLAPSED single-flight yields
    one regen — the first reader's refresh fills L1, and every later read is a
    plain fresh hit that never reaches the dice. Such a test passes with the
    mechanism it claims to test removed. Only readers that are all inside the
    SAME regeneration window (origin delay = 50ms) can distinguish "one reader
    regenerates and the rest ride the claim" from "each reader regenerates".

    Latency is asserted PER REQUEST, not aggregated over the loop: an aggregate
    bound hides one multi-second stall inside a budget sized for the whole burst,
    and a stall is exactly what the NGX_ERROR path would produce if it waited on
    the dead lock channel instead of failing fast.

    Two harness constraints that are easy to get wrong (both cost a debug round):

    1. `slug`, not `uri`, is what the origin counter matches. proxy_pass strips
       the /lock/ prefix, so the origin logs "/<slug>" -- `hits_for(uri)` would
       match NOTHING and read 0 regens forever, which is indistinguishable from
       the canary's genuine failure signature. Scope on the slug, which is unique
       per run (so the count is immune to another test's async bg traffic, per
       the drain_origin boundary lesson) AND is what actually lands in the log.
    2. The refresh dice is driven by ngx_time(), which has ONE-SECOND
       granularity (swr.c: `elapsed = now - fresh_until`, threshold =
       elapsed/window * beta). At elapsed == 0 the threshold is 0 and the dice
       CANNOT fire, whatever beta is. sleep(1.4) (fresh=1s) puts the first read ~0.4s past
       fresh_until, i.e. still elapsed == 0 for up to ~0.6s more; the barrier
       burst then rides the wait_for below rather than assuming an instant regen.
       Do not "optimise" the wait_for into a fixed short sleep -- a burst that
       lands entirely inside elapsed == 0 legitimately produces zero regens until
       the clock ticks."""
    slug = f"redis-outage-{time.time_ns()}"
    uri = f"/lock1/{slug}"
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    s, _body_a, h = fetch(ng.port, uri)             # prime -> origin -> L1 + L2
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "prime never wrote L2"

    time.sleep(1.4)                                # now stale (fresh=1s)

    # Simulate the outage: Redis goes away mid-flight, AFTER the prime succeeded
    # and BEFORE any refresh's lock NX is attempted. Every subsequent lock
    # attempt on this key fails at connect(), i.e. NGX_ERROR, never NGX_DECLINED.
    redis.stop()
    try:
        drain_origin(origin)           # absorb any stray async bg before counting
        base = origin.hits_for(slug)

        # All readers rendezvous at the barrier, then hit the stale key at once.
        # beta=5000 makes the dice fire on the first of them; the rest arrive
        # while that regen is still in flight (origin delay 50ms), so they can
        # only be absorbed by the single-flight claim -- not by an already-filled
        # L1. Losing Redis for the lock must not (a) hang a request, (b) serve
        # stale forever with zero regen, or (c) regen once per reader (that would
        # mean single-flight collapsed entirely, not "degraded to per-box").
        readers = 24
        barrier = threading.Barrier(readers)

        def _reader(_i: int) -> tuple[int, float]:
            barrier.wait()
            t = time.monotonic()
            st, _, _ = fetch(ng.port, uri)
            return st, time.monotonic() - t

        with concurrent.futures.ThreadPoolExecutor(max_workers=readers) as pool:
            results = list(pool.map(_reader, range(readers)))

        bad = [st for st, _ in results if st != 200]
        assert not bad, f"stale reads during redis outage returned {set(bad)}"

        # PER-REQUEST latency: no single reader may park on the dead lock
        # channel. The NGX_ERROR path is a connect() refusal (immediate), and a
        # loser rides the local claim and is served stale at once -- neither
        # waits on Redis. The real failure mode this guards is a lock_timeout
        # park (~5s, the V-HANG class), so the bound is generous enough to
        # survive valgrind/slow-CI scheduling while still catching that stall.
        worst = max(d for _, d in results)
        assert worst < 3.0, \
            f"a stale read during the redis outage stalled {worst:.1f}s -- the " \
            f"NGX_ERROR lock path parked instead of failing fast " \
            f"(latencies: {sorted(round(d, 2) for _, d in results)})"

        # 5s literal, NOT HTTP_TIMEOUT. This is a semantic deadline -- "the
        # NGX_ERROR fallback regenerated at all" -- not a socket read ceiling,
        # and the two only ever coincided numerically. Borrowing the client
        # timeout meant any future widening of it would silently grant a broken
        # fallback path more time to look correct.
        assert wait_for(
            lambda: origin.hits_for(slug) > base, timeout=5.0), \
            "lock NGX_ERROR fallback failed: 0 origin regens during a redis " \
            "outage -- the NGX_ERROR lock channel was treated like a peer " \
            "holding the lock (NGX_DECLINED), so the key is stuck stale forever"
        drain_origin(origin)           # let every in-flight regen land + settle

        regens = origin.hits_for(slug) - base
        # Path-scoped (hits_for), so another test's async bg traffic cannot
        # inflate this. Upper bound allows the multi-worker debug build: the
        # claim is per-WORKER shm state, so up to one regen per worker can race
        # in before the claim is visible -- but 24 readers collapsing to a small
        # constant is still categorically "single-flight held", whereas a
        # collapse reads ~24.
        assert regens <= 4, \
            f"lock NGX_ERROR fallback failed: {regens} origin regens from " \
            f"{readers} concurrent stale readers during a redis outage (want a " \
            f"small constant -- per-box single-flight degrade; ~{readers} means " \
            f"single-flight collapsed entirely)"
    finally:
        redis.start()                  # restore for cleanup / assert_clean_logs
        drain_origin(origin)


def test_cold_single_flight_cross_node(ng: Nginx, origin: Origin,
                                       redis: RedisServer) -> None:
    """v10 cross-node: two nodes sharing one Redis collapse a CONCURRENT cold
    burst to ~1 origin fetch. The node that wins the SET NX PX regenerates and
    write-throughs to L2; the other node's local winner loses the NX and waits
    for that L2 fill instead of going to origin too."""
    uri = "/coldl2/sf"
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    b = _spawn_node(ng, "server-cold", 7)
    try:
        base = origin.hits
        ports = [ng.port, b.port]
        # 40 concurrent first-hits split across both cold nodes.
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
            results = list(pool.map(
                lambda i: fetch(ports[i % 2], uri), range(40)))
        assert {r[0] for r in results} == {200}, \
            f"cross-node cold burst returned {set(r[0] for r in results)}"
        bodies = {r[1] for r in results}
        assert len(bodies) == 1, \
            f"cross-node cold burst served {len(bodies)} distinct bodies"
        time.sleep(0.4)                            # let any in-flight regen land
        regens = origin.hits - base
        # One node regenerates; the other L2-fills. Allow a little slack for the
        # NX-resolution window across two event loops.
        assert regens <= 3, \
            f"cross-node cold single-flight failed: {regens} origin fetches"
        time.sleep(0.2)
        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()
        drain_origin(origin)


# CT-L2-SET-FAIL-LOCK-HELD / CT-L2-UNLOCK-EVAL-SILENT: a one-worker fault_alloc
# node (core.py's BP-C1 config) with two L2 locations. /coldl2/ mirrors the
# main harness's /coldl2/ (same $uri key and ct: prefix, so the same lock key)
# so the main node can act as the second node on one Redis. /l2noeval/ logs
# in as an ACL user without EVAL.
_L2LOCK_NOEVAL_USER = "ctnoeval"
_L2LOCK_SET_FN = "ngx_http_cache_turbo_redis_set"
_L2LOCK_SRC = pathlib.Path(__file__).resolve().parents[3] / "src"


def _l2lock_node(ng: Nginx, redis_port: int) -> Nginx:
    root = ng.root.parent / "fault-alloc-l2lock"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        (root / "conf").mkdir(parents=True, exist_ok=True)
        (root / "logs").mkdir(parents=True, exist_ok=True)
        text = _fault_alloc_config(root, node.port, node.module,
                                   node.origin_port)
        anchor = "        location /fa/ {"
        assert text.count(anchor) == 1, "fault config layout changed"
        redis = f"127.0.0.1:{redis_port} prefix=ct: timeout=250ms"
        extra = f"""        location /coldl2/ {{
            cache_turbo          fa;
            cache_turbo_key      $uri;
            cache_turbo_valid    30s;
            cache_turbo_lock_ttl 5s;
            cache_turbo_redis    {redis};
            proxy_pass http://127.0.0.1:{node.origin_port}/;
        }}

        location /l2noeval/ {{
            cache_turbo          fa;
            cache_turbo_key      $uri;
            cache_turbo_valid    30s;
            cache_turbo_lock_ttl 5s;
            cache_turbo_redis    {redis} user={_L2LOCK_NOEVAL_USER} password=x;
            proxy_pass http://127.0.0.1:{node.origin_port}/;
        }}

"""
        (root / "conf" / "nginx.conf").write_text(
            text.replace(anchor, extra + anchor), encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    return node


def _site_function(site: str) -> str:
    """Name of the module function containing a fault site "<file>:<line>":
    the nearest definition line above it (nginx style puts the name at
    column 0, return type on the line before)."""
    path, line = site.rsplit(":", 1)
    lines = (_L2LOCK_SRC / pathlib.Path(path).name).read_text(
        encoding="utf-8").splitlines()
    for text in reversed(lines[:int(line)]):
        m = re.match(r"(ngx_\w+)\(", text)
        if m:
            return m.group(1)
    return ""


def _fail_l2_set(c: _FaultAlloc, redis: RedisServer, loc: str,
                 tag: str) -> tuple[str, int, int]:
    """Fail one allocation inside redis_set() on a cold miss at `loc`.

    Measures the funnel calls of a cold miss (fresh key, far arm), then arms
    N = count .. 1 (the store is the tail of the request), each on a fresh
    key, until the injected failure lands in redis_set. Returns the key's
    uri, its status and N. Each probe's keys are deleted from Redis."""
    def fresh(i: int) -> str:
        return f"{loc}{tag}-{i}"

    uri = fresh(0)
    c.ctl(f"?n={c.FAR}")
    try:
        st, _, h = fetch_raw(c.port, uri)
    finally:
        r = c.ctl("?n=0")
    assert st == 200 and r["fired"] == "0", \
        f"{loc}: unarmed cold miss: {st} {h} {r}"
    count = int(r["calls"])
    redis.cli("DEL", l2_key(uri), lock_key(uri))
    sites = []
    for n in range(count, 0, -1):
        uri = fresh(n)
        c.ctl(f"?n={n}")
        try:
            st, _, _ = fetch_raw(c.port, uri)
        finally:
            r = c.ctl("?n=0")
        if r["fired"] == "1":
            fn = _site_function(r["site"])
            if fn == _L2LOCK_SET_FN:
                return uri, st, n
            sites.append(f"{n}:{fn}")
        redis.cli("DEL", l2_key(uri), lock_key(uri))
    raise AssertionError(f"{loc}: no allocation of {count} landed in "
                         f"{_L2LOCK_SET_FN}: {sites}")


def test_l2_set_fail_releases_cross_node_lock(ng: Nginx, origin: Origin,
                                              redis: RedisServer) -> None:
    """CT-L2-SET-FAIL-LOCK-HELD: a cold-miss winner whose L2 SET is dropped
    before the wire (here: an injected allocation failure inside redis_set)
    will never write L2, so it must release the cross-node lock it won.

    Before the fix set() returned void: the store went to L1 only and the
    lock lived until PX expiry (lock_ttl 5s), so node A itself never
    noticed (its follow-ups hit L1) while every other node's cold miss lost
    the SET NX and waited lock_timeout (5s) for a fill that never came.

    Node A is a one-worker fault_alloc node; node B is the main harness,
    whose /coldl2/ shares A's key and prefix. Oracles: the lock key is gone
    from Redis (external to the module), L2 holds no object, and B's cold
    miss for the same key reaches the origin well inside lock_timeout.

    Negative control: drop the l2_unlock_failed() call after the
    backend->set() in body_filter_store_tail (filters.c); the lock-key wait
    below fails with the lock still held (PTTL ~5000)."""
    node = _l2lock_node(ng, redis.port)
    node.write_config()
    node.config_test()
    node.start()
    try:
        c = _FaultAlloc(node.port)
        uri, st, n = _fail_l2_set(c, redis, "/coldl2/", "setfail")
        assert st == 200, f"set failure at N={n} must still serve: {st}"
        assert wait_for(lambda: redis.cli("EXISTS", lock_key(uri)) == "0",
                        timeout=1.5), (
            f"N={n}: the winner's L2 SET failed but its cross-node lock is "
            f"still held (PTTL {redis.cli('PTTL', lock_key(uri))}ms): every "
            f"other node waits lock_timeout")
        assert redis.cli("EXISTS", l2_key(uri)) == "0", \
            f"N={n}: the failed SET still wrote L2"

        base = origin.hits
        t0 = time.time()
        sb, _, hb = fetch(ng.port, uri)
        elapsed = time.time() - t0
        assert sb == 200 and "x-cache" not in hb, \
            f"node B cold miss after A's failed store: {sb} {hb}"
        assert origin.hits - base == 1, "node B did not reach the origin"
        budget = 2.0 * sanitizer_time_scale()
        assert elapsed < budget, (
            f"node B took {elapsed:.2f}s: it waited out node A's lock "
            f"(lock_timeout 5s) instead of regenerating (<{budget:.1f}s)")
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()
        drain_origin(origin)


_L2_OUTCOME_KEYS = ("l2_lookup_errors", "l2_store_errors", "l2_backoff_skips")


def _l2_misses(ng: Nginx) -> int:
    """Zone main's l2_misses counter."""
    _, b, _ = fetch(ng.port, "/_cache")
    return int(json.loads(b)["l2_misses"])


def _l2_outcomes(ng: Nginx) -> tuple[int, int, int]:
    """The three CT-STATS-OUTCOMES-L2 zone counters off zone main's endpoint."""
    _, b, _ = fetch(ng.port, "/_cache")
    d = json.loads(b)
    return (int(d[_L2_OUTCOME_KEYS[0]]), int(d[_L2_OUTCOME_KEYS[1]]),
            int(d[_L2_OUTCOME_KEYS[2]]))


class _PlantedRedis(DirtyRedis):
    """A fake Redis whose GET and SET replies are chosen per test: "nil" /
    "ok" (a well-formed reply), "garbage" (a frame no RESP parser accepts) or
    "silent" (never answers, so the driver's own timeout fires). "held" and
    "held-garbage" park the reply until `release` is set, then answer
    normally or with garbage. A list of modes answers successive commands in
    order and then keeps its last entry. `seen` counts commands received and
    `garbage_sent` the garbage replies fully written; `garbage_closed` counts
    connections that got a garbage reply and were then closed by nginx (EOF
    or reset seen while the peer was still running). A held reply is sent
    only after an explicit `release`: a hold that expires first is a fixture
    failure, recorded in `expired` (the connection is dropped, nothing is
    sent) for the test to assert empty. `get_log` records (key, mode) for
    every GET so a test can tell which key a failed GET targeted."""

    def __init__(self, port: int, get: str, set_: str) -> None:
        super().__init__(port)
        self.modes: dict[bytes, str | list[str]] = {b"GET": get,
                                                     b"SET": set_}
        self.release = threading.Event()
        self.seen: dict[bytes, int] = {}
        self.garbage_sent = 0
        self.garbage_closed = 0
        self.expired: list[bytes] = []
        self.replies: list[tuple[bytes, str]] = []
        self.get_log: list[tuple[bytes, str]] = []
        # time.monotonic() at which each command arrived, per command name
        self.received: dict[bytes, list[float]] = {}
        self._conns: list[socket.socket] = []
        self._handlers: list[threading.Thread] = []

    def _accept_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while self._running:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            handler = threading.Thread(target=self._serve, args=(conn,),
                                       daemon=True)
            with self._lock:
                self.accepts += 1
                if not self._running:
                    conn.close()
                    return
                self._conns.append(conn)
                self._handlers.append(handler)
            handler.start()

    def stop(self) -> None:
        """Stop the listener and every accepted connection: pending holds are
        cancelled (a cancelled hold replies nothing), every accepted socket is
        shut and closed and the handler threads are joined, so no handler can
        reply once stop() has returned."""
        self._running = False
        self.release.set()
        super().stop()
        with self._lock:
            conns, self._conns = self._conns, []
            handlers, self._handlers = self._handlers, []
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        for handler in handlers:
            handler.join(timeout=5)

    @staticmethod
    def _first_arg(raw: bytes) -> bytes:
        """The first argument (the key) of one complete RESP array."""
        parts = raw.split(b"\r\n")
        return parts[4] if len(parts) > 4 else b""

    def count(self, command: bytes) -> int:
        """Commands of this name received so far."""
        with self._lock:
            return self.seen.get(command, 0)

    def received_at(self, command: bytes, nth: int) -> float | None:
        """time.monotonic() at which the nth (1-based) command of this name
        arrived, or None if fewer have."""
        with self._lock:
            times = self.received.get(command, [])
            return times[nth - 1] if len(times) >= nth else None

    def _recv(self, conn: socket.socket, sent_garbage: bool) -> bytes:
        """One recv(); b"" once nginx closed the connection (EOF or reset).
        That close counts in garbage_closed if the connection carried a
        garbage reply and stop() has not run (stop() shuts the accepted
        sockets itself)."""
        try:
            chunk = conn.recv(65536)
        except ConnectionResetError:
            chunk = b""
        if not chunk and sent_garbage and self._running:
            with self._lock:
                self.garbage_closed += 1
        return chunk

    def _serve(self, conn: socket.socket) -> None:
        buf = b""
        sent_garbage = False
        try:
            conn.settimeout(10)
            while self._running:
                parsed = self._pop_command(buf)
                while parsed is None:
                    chunk = self._recv(conn, sent_garbage)
                    if not chunk:
                        return
                    buf += chunk
                    parsed = self._pop_command(buf)
                raw = buf
                command, buf = parsed
                raw = raw[:len(raw) - len(buf)]
                with self._lock:
                    self.seen[command] = self.seen.get(command, 0) + 1
                    self.received.setdefault(command, []).append(
                        time.monotonic())
                    mode = self.modes.get(command, "ok")
                    if isinstance(mode, list):
                        mode = mode.pop(0) if len(mode) > 1 else mode[0]
                    self.replies.append((command, mode))
                    if command == b"GET":
                        self.get_log.append((self._first_arg(raw), mode))
                if mode.startswith("held"):
                    released = self.release.wait(10)
                    if not self._running:
                        return  # stop() cancelled the hold: reply nothing
                    if not released:
                        with self._lock:
                            self.expired.append(command)
                        return
                    mode = mode[len("held-"):] or "ok"
                if mode == "silent":
                    continue
                if mode == "garbage":
                    conn.sendall(b"?garbage\r\n")
                    sent_garbage = True
                    with self._lock:
                        self.garbage_sent += 1
                elif command == b"EVAL":
                    conn.sendall(b":1\r\n")  # owner-checked lock release
                elif command == b"GET":
                    conn.sendall(b"$-1\r\n")
                else:
                    conn.sendall(b"+OK\r\n")
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _avdirty_marker_legs(ng: Nginx, pconn: http.client.HTTPConnection,
                         peer: _PlantedRedis, stamp: int,
                         settle: Callable[[tuple[int, int, int],
                                           tuple[int, int, int], str], None]
                         ) -> None:
    """test_l2_outcome_counters legs for Vary marker GET failures without a
    backoff skip (/avdirty/ on the planted peer, connect_backoff=0)."""
    # A warm marker revalidation whose GET fails is served from the
    # resident L1 node and still counts one lookup error; l2_misses does
    # not move. The same failed revalidation for a
    # variant not in L1 falls through to origin and counts once, not
    # twice (fail-open count, then the object phase's synthetic
    # NGX_ERROR behind the same latch). A cold marker GET that misses
    # followed by a failed object GET counts once.
    lang = {"Accept-Language": "en"}
    warm = f"/avdirty/warm-{stamp}?v=al"
    before = _l2_outcomes(ng)
    s, _, h = _fetch_keepalive(pconn, warm, lang)
    filled = time.monotonic()
    assert s == 200 and h.get("x-ct-status") != "HIT", \
        f"cold varied fill: {s} {h}"
    settle(before, (0, 0, 0), "cold varied fill, healthy planted peer")
    age = 1.2 - (time.monotonic() - filled)
    if age > 0:
        time.sleep(age)  # marker age >= cache_turbo_vary_marker_revalidate
    peer.modes[b"GET"] = "garbage"
    before = _l2_outcomes(ng)
    misses = _l2_misses(ng)
    mark = len(peer.get_log)
    s, _, h = _fetch_keepalive(pconn, warm, lang)
    assert s == 200 and h.get("x-ct-status") == "HIT", \
        f"warm marker revalidation with a failed GET: {s} {h}"
    # a served-from-L1 request can only have sent its Vary marker GET: that
    # is the marker key of this base key, which the "de" request must hit too
    failed = peer.get_log[mark:]
    assert len(failed) == 1 and failed[0][1] == "garbage", \
        f"warm revalidation GETs: {failed}"
    marker_key = failed[0][0]
    assert marker_key, "the planted peer did not record the marker GET key"
    settle(before, (1, 0, 0),
           "warm Vary marker revalidation GET failed, served from L1")
    assert _l2_misses(ng) == misses, "a served-from-L1 request moved " \
        "l2_misses"
    before = _l2_outcomes(ng)
    misses = _l2_misses(ng)
    mark = len(peer.get_log)
    s, _, h = _fetch_keepalive(pconn, warm, {"Accept-Language": "de"})
    assert s == 200 and h.get("x-ct-status") != "HIT", \
        f"failed revalidation for a variant not in L1: {s} {h}"
    # the failed GET of this request must be the Vary marker GET (the object
    # phase never sends one behind the latch), not an object GET
    failed = peer.get_log[mark:]
    assert failed == [(marker_key, "garbage")], \
        f"fall-through GETs {failed}: wanted only the failed marker GET " \
        f"{marker_key!r}"
    settle(before, (1, 0, 0),
           "failed warm marker revalidation falling through to origin")
    assert _l2_misses(ng) == misses + 1, "fall-through l2_misses"
    peer.modes[b"GET"] = ["nil", "garbage"]
    before = _l2_outcomes(ng)
    s, _, h = _fetch_keepalive(pconn, f"/avdirty/cold-{stamp}?v=al", lang)
    assert s == 200 and h.get("x-ct-status") != "HIT", \
        f"marker miss then failed object GET: {s} {h}"
    settle(before, (1, 0, 0),
           "cold Vary marker GET miss followed by a failed object GET")
    peer.modes[b"GET"] = "nil"


def _held_get_legs(ng: Nginx, peer: _PlantedRedis, stamp: int,
                   settle: Callable[[tuple[int, int, int],
                                     tuple[int, int, int], str], None]
                   ) -> None:
    """test_l2_outcome_counters legs for a failed GET whose request is then
    served by something other than the miss path (CR7-F3, PA7-F1, PA7-F2).
    The planted peer holds request A's GET (or the cold winner's NX lock SET)
    until request B has filled L1, so the ordering is fixed by the peer, not
    by timing: A's failure is released only after B's fill is in L1."""

    def background(uri: str, headers: dict[str, str]) -> Callable[[],
                                                                   tuple]:
        out: list = []
        t = threading.Thread(target=lambda: out.append(fetch(
            ng.port, uri, headers=headers)), daemon=True)
        t.start()

        def join() -> tuple:
            t.join(timeout=HTTP_TIMEOUT)
            assert out, f"{uri}: held request never completed"
            return out[0]
        join.pending = t.is_alive  # type: ignore[attr-defined]
        return join

    lang = {"Accept-Language": "en"}
    legs = (
        # CR7-F3: A's object GET fails after B filled L1: A is served from
        # L1 and still counts one lookup error; only B moves l2_misses.
        (f"/l2hold/obj-{stamp}", {}, ["held-garbage", "nil"], 1,
         "object GET failed, request then served from L1 (concurrent fill)"),
        # PA7-F1: A's cold Vary marker GET fails after B installed the L1
        # marker and variant: A is served from L1 and counts once.
        (f"/avhold/marker-{stamp}?v=al", lang,
         ["held-garbage", "nil", "nil"], 2,
         "cold Vary marker GET failed, request then served from L1"),
    )
    for uri, hdrs, modes, sets, what in legs:
        peer.release = threading.Event()
        peer.modes[b"GET"] = list(modes)
        peer.modes[b"SET"] = "ok"
        gets, set_seen = peer.count(b"GET"), peer.count(b"SET")
        before = _l2_outcomes(ng)
        misses = _l2_misses(ng)
        garbage = peer.garbage_sent
        mark = len(peer.get_log)
        join_a = background(uri, hdrs)
        assert wait_for(lambda gets=gets: peer.count(b"GET") >= gets + 1), \
            f"{what}: request A's GET never reached the peer"
        s, _, h = fetch(ng.port, uri, headers=hdrs)
        assert s == 200 and h.get("x-ct-status") != "HIT", \
            f"{what}: filler B {s} {h}"
        assert wait_for(lambda set_seen=set_seen, sets=sets: peer.count(b"SET") >= set_seen + sets), \
            f"{what}: B's write-through never reached the peer"
        # A is still parked on its held GET: its reply has not been sent, so
        # nginx has not counted a lookup error and A has not completed
        assert join_a.pending(), \
            f"{what}: request A completed before the release"
        assert _l2_outcomes(ng) == before, \
            f"{what}: outcomes moved before the release: " \
            f"{_l2_outcomes(ng)} vs {before}"
        assert peer.garbage_sent == garbage, \
            f"{what}: garbage was sent before the release"
        peer.release.set()
        assert wait_for(lambda garbage=garbage: peer.garbage_sent > garbage), \
            f"{what}: no garbage reply was sent after the release"
        s, _, h = join_a()
        assert s == 200 and h.get("x-ct-status") == "HIT", \
            f"{what}: request A {s} {h}"
        settle(before, (1, 0, 0), what)
        assert _l2_misses(ng) == misses + 1, \
            f"{what}: only filler B may move l2_misses"
        # which key the held, failed GET hit: the object leg has no Vary
        # marker (auto_vary off), so A's failed GET and B's miss are both
        # on the object key; the marker leg's failed GET is on the marker
        # key, which differs from the object key B's last GET asked for
        log = peer.get_log[mark:]
        assert [m for _, m in log] == modes, \
            f"{what}: GET modes {log}: wanted {modes}"
        failed_key = log[0][0]
        assert failed_key, f"{what}: no recorded key for the failed GET"
        keys = [k for k, _ in log]
        if sets == 1:
            assert keys == [failed_key] * 2, \
                f"{what}: the failed GET must be on the object key like " \
                f"B's miss: {keys}"
        else:
            assert keys[1] == failed_key and keys[2] != failed_key, \
                f"{what}: the failed GET must be on the Vary marker key " \
                f"{failed_key!r}, then B's object GET on another key: " \
                f"{keys}"

    # PA7-F2: lock-ON cold miss. B wins the per-box claim and its NX lock
    # SET is held; A misses L2, cold-waits behind B and its re-poll GETs
    # fail. B's lock is held until A processed two failed re-polls; then B's
    # lock is granted and B fills; A is served from L1 and counts one lookup
    # error however many re-polls failed (the l2_lookup_error_counted latch).
    what = "cold-wait re-poll GET failed (lock ON)"

    def delta_lookup(before: tuple[int, int, int]) -> int:
        return _l2_outcomes(ng)[0] - before[0]

    uri = f"/coldhold/repoll-{stamp}"
    peer.release = threading.Event()
    peer.modes[b"GET"] = "nil"
    peer.modes[b"SET"] = ["held", "ok"]
    set_seen = peer.count(b"SET")
    garbage = peer.garbage_sent
    before = _l2_outcomes(ng)
    misses = _l2_misses(ng)
    join_b = background(uri, {})
    assert wait_for(lambda: peer.count(b"SET") >= set_seen + 1), \
        f"{what}: winner B's NX lock SET never reached the peer"
    # B is parked on its lock: A's initial GET misses, its re-polls fail.
    # nginx's L2 op timeout and lock_timeout are 5 s, so every wait before
    # B's release shares ONE monotonic deadline measured from the peer's own
    # receipt of B's held SET (the peer hold is 10 s and outlasts it). It is
    # unscaled (no sanitizer scaling) and a check past it fails at once.
    budget_s = 4.0
    held_at = peer.received_at(b"SET", set_seen + 1)
    assert held_at is not None, f"{what}: no receipt time for B's held SET"
    deadline = held_at + budget_s

    def within(pred: Callable[[], bool], msg: str) -> None:
        while not pred():
            assert time.monotonic() < deadline, \
                f"{msg} (pre-release budget {budget_s:.0f}s from the peer's " \
                f"receipt of B's held SET, under nginx's 5s lock_timeout; " \
                f"peer saw {peer.seen}, garbage replies " \
                f"{peer.garbage_sent - garbage})"
            time.sleep(0.02)

    peer.modes[b"GET"] = ["nil", "garbage"]
    mark = len(peer.replies)
    join_a = background(uri, {})

    def a_get_modes() -> list[str]:
        with peer._lock:
            return [m for c, m in peer.replies[mark:] if c == b"GET"]

    # A's initial miss, then two failed re-polls on the wire, then a further
    # re-poll GET: A processed the second failure and polled again
    within(lambda: peer.garbage_sent >= garbage + 2,
           f"{what}: A's re-poll GETs never failed twice behind B's lock")
    within(lambda: len(a_get_modes()) >= 4,
           f"{what}: A sent no further GET after its second failed re-poll")
    a_gets = a_get_modes()
    assert a_gets[:3] == ["nil", "garbage", "garbage"], \
        f"{what}: A's GETs {a_gets}: wanted an initial miss, then two " \
        f"failed re-polls"
    # B's lock is still held: nginx counted two failed re-polls as ONE lookup
    # error (the l2_lookup_error_counted latch)
    assert delta_lookup(before) == 1, \
        f"{what}: {delta_lookup(before)} lookup errors after two failed " \
        f"re-polls: the latch must count one"
    assert join_a.pending(), f"{what}: A completed before B's release"
    assert time.monotonic() < deadline, \
        f"{what}: pre-release budget {budget_s:.0f}s from the peer's " \
        f"receipt of B's held SET has passed before B's release"
    # B is still parked on its held lock SET: a B that completed without
    # waiting for it never exercised the held-lock ordering this leg needs
    assert join_b.pending(), \
        f"{what}: winner B completed before its held lock SET was released"
    peer.release.set()
    s, _, _ = join_b()
    assert s == 200, f"{what}: winner B {s}"
    s, _, h = join_a()
    assert s == 200 and h.get("x-ct-status") == "HIT", \
        f"{what}: cold-waiting A {s} {h}"
    settle(before, (1, 0, 0), what)
    assert _l2_misses(ng) == misses + 2, f"{what}: l2_misses"
    peer.modes[b"GET"] = "nil"
    peer.modes[b"SET"] = "ok"
    assert not peer.expired, \
        f"held replies expired before their release: {peer.expired}"


def _purge_del_error_leg(ng: Nginx,
                         settle: Callable[[tuple[int, int, int],
                                           tuple[int, int, int], str], None],
                         stamp: int) -> None:
    """test_l2_outcome_counters leg: a PURGE DEL that gets a classified
    backend error (a garbage reply, reason != NONE) never moves
    l2_store_errors. A healthy DEL has reason NONE, so only a failing one
    catches a dropped is_store gate in l2_account (the DEL would count as a
    failed SET). The fill goes through /redisdirtypurge/ and is dropped from L1
    by a PURGE of the same zoned location, whose L2 DEL (and lock-key DEL)
    go to the same planted peer; an admin purge location has no zone, so it
    could never move the counter."""
    peer = _PlantedRedis(ng.port + PORT_OFFSETS["redis_purge_reply"], "nil",
                         "ok")
    peer.start()
    try:
        uri = f"/redisdirtypurge/del-{stamp}"
        s, _, _ = fetch(ng.port, uri)
        assert s == 200, f"purge DEL fill: {s}"
        assert wait_for(lambda: peer.count(b"SET") >= 1), \
            "purge DEL leg: the write-through SET never reached the peer"
        peer.modes[b"DEL"] = "garbage"
        dels = peer.count(b"DEL")
        garbage = peer.garbage_sent
        closed = peer.garbage_closed
        before = _l2_outcomes(ng)
        s, pb, _ = fetch_raw(ng.port, uri, method="PURGE")
        assert s == 503 and json.loads(pb) == {
            "error": "l2 delete failed", "complete": False}, \
            f"PURGE against a garbage-replying peer: {s} {pb}"
        assert wait_for(lambda: peer.count(b"DEL") > dels
                        and peer.garbage_sent > garbage), \
            "purge DEL leg: the DEL never reached the peer or was not failed"
        # A written garbage reply is not yet an accounted one. Both DELs go
        # out in one operation on one connection, and nginx closes a failed
        # connection in redis_op_done() only after its first statement,
        # redis_l2_account(), so the peer seeing it closed proves the failure
        # was accounted before the zero settle below reads the zone.
        assert wait_for(lambda: peer.count(b"DEL") >= dels + 2
                        and peer.garbage_sent > garbage
                        and peer.garbage_closed > closed), \
            f"purge DEL leg: nginx did not close the garbage-answered DEL " \
            f"connection, so the failed DEL was never processed and " \
            f"accounted (DELs {peer.count(b'DEL') - dels}, garbage replies " \
            f"{peer.garbage_sent - garbage}, closed by nginx " \
            f"{peer.garbage_closed - closed})"
        settle(before, (0, 0, 0), "PURGE DEL with a classified error")

        # "+OK" is a well-formed reply, but not the count a DEL answers with:
        # it does not show that the key is gone.
        s, _, _ = fetch(ng.port, uri)
        assert s == 200, f"purge DEL refill: {s}"
        peer.modes[b"DEL"] = "ok"
        dels = peer.count(b"DEL")
        s, pb, _ = fetch_raw(ng.port, uri, method="PURGE")
        assert peer.count(b"DEL") > dels, "the DEL never reached the peer"
        assert s == 503 and json.loads(pb) == {
            "error": "l2 delete failed", "complete": False}, \
            f"PURGE against a peer that answers DEL with +OK: {s} {pb}"
        assert not peer.expired, f"held replies expired: {peer.expired}"
    finally:
        peer.stop()


def _errlog_count_in_window(ng: Nginx, start: int, needle: str) -> int:
    """How many logs/error.log lines written strictly after byte offset
    `start` contain `needle`. Same window discipline as
    _errlog_l2_promote_rc_in_window."""
    log = ng.root / "logs" / "error.log"
    try:
        with log.open("rb") as f:
            f.seek(start)
            tail = f.read()
    except OSError as exc:
        raise AssertionError(f"error.log unreadable: {exc}") from None
    return sum(needle in ln
               for ln in tail.decode("utf-8", errors="replace").splitlines())


def _launch_fail_legs(ng: Nginx,
                      settle: Callable[[tuple[int, int, int],
                                        tuple[int, int, int], str], None],
                      stamp: int) -> None:
    """test_l2_outcome_counters legs for a GET that cannot launch for a
    non-backoff reason (CR5-F2): the peer is the loopback-range broadcast
    address 127.255.255.255, so connect() fails synchronously (ENETUNREACH,
    no packet is sent and nothing is bound) and the driver
    returns NGX_DECLINED before any op is in flight. The lookup counts once
    per request in l2_lookup_errors (never a backoff skip, connect_backoff=0)
    and l2_misses does not move (l2_done stays 0). The write-through SETs
    fail to launch the same way and count as store errors, once per op.

    CT-L2-DECLINE-DOUBLE-GET: the outcome counters cannot see how many GETs
    a request launched (l2_lookup_error_counted latches the second one), so
    each leg also counts the launches themselves. Every op this request
    sends to the peer logs one "connect() to <peer> failed" line; the
    failed SETs are the store-error delta and the failed variant-index SADDs
    the varidx_drops delta, so the rest are GETs: one object GET per request,
    plus one Vary marker GET on the cold varied miss, never a repeat."""
    peer = ("connect() to 127.255.255.255:"
            f"{ng.port + PORT_OFFSETS['l2_launch_fail_peer']} failed")
    for uri, label, want, gets in (
            (f"/l2launchfail/obj-{stamp}", "redis object GET", (1, 1, 0), 1),
            (f"/mclaunchfail/obj-{stamp}", "memcached object GET", (1, 1, 0),
             1),
            # marker GET and object GET both fail to launch: one lookup
            # error (shared latch), object + marker SETs fail: two stores
            (f"/avlaunchfail/cold-{stamp}?v=al",
             "redis Vary marker GET + object GET", (1, 2, 0), 2)):
        before = _l2_outcomes(ng)
        misses = _l2_misses(ng)
        drops = _admin_stat(ng, "varidx_drops")
        start = _errlog_window_start(ng)
        s, _, _ = fetch(ng.port, uri, headers={"Accept-Language": "en"})
        assert s == 200, f"{label} launch failure: {s}"
        settle(before, want,
               f"{label} that could not launch (synchronous connect failure)")
        assert _l2_misses(ng) == misses, \
            f"{label} launch failure moved l2_misses"
        connects = _errlog_count_in_window(ng, start, peer)
        sadds = _admin_stat(ng, "varidx_drops") - drops
        assert connects - want[1] - sadds == gets, (
            f"{label}: {connects} failed connects to the peer, {want[1]} "
            f"SETs and {sadds} SADDs -> {connects - want[1] - sadds} GET "
            f"launches, expected {gets} (a declined GET was relaunched)")


def test_l2_outcome_counters(ng: Nginx, origin: Origin, redis: RedisServer,
                             mc: MemcachedServer) -> None:
    """CT-STATS-OUTCOMES-L2: the zone l2_lookup_errors / l2_store_errors /
    l2_backoff_skips counters move exactly once per failed L2 object GET, per
    failed L2 object SET and per backoff-skipped attempt, and never for a
    healthy backend or an admin purge.

    Oracles are exact deltas off the zone stats endpoint (response equality
    cannot tell: every L2 failure is a plain origin serve). The write-through
    SET after a cold miss is a counted op too, so each leg names which of the
    GET and SET legs fail. Deltas are (lookup_errors, store_errors,
    backoff_skips).

    Negative controls (scratch src edits, each must turn this test red):
    drop the access_l2_failed() call in the access handler; move it below
    the L1 phase (the served-from-L1 legs go red); drop its
    l2_lookup_error_counted check (the lock-ON and re-poll legs count more
    than once); count a backoff-skipped GET as a lookup error;
    drop the is_store gate in l2_account so a DEL/tag op counts as a SET
    (the purge-DEL-with-a-garbage-reply leg, _purge_del_error_leg; a healthy
    DEL has reason NONE and cannot catch it);
    drop the access_l2_declined call after the Vary marker GET; drop the
    l2_backoff_counted latch in access_l2_declined; drop the
    launch-failure l2_lookup_errors bump in access_l2_declined; drop its
    l2_lookup_error_counted check; stop the /mc/ location writing through
    (the healthy memcached key check goes red); call backend->get a second
    time after a launch-failed object GET (the counters stay green, the
    launch count in _launch_fail_legs goes red)."""
    stamp = int(time.time() * 1000)

    def delta(before: tuple[int, int, int]) -> tuple[int, int, int]:
        now = _l2_outcomes(ng)
        return (now[0] - before[0], now[1] - before[1], now[2] - before[2])

    def settle(before: tuple[int, int, int], want: tuple[int, int, int],
               what: str) -> None:
        """The write-through SET is fire-and-forget: wait for the expected
        delta, then re-read after a beat to prove nothing counts twice."""
        wait_for(lambda: delta(before) == want, timeout=3.0)
        got = delta(before)
        assert got == want, (f"{what}: (lookup_errors, store_errors, "
                             f"backoff_skips) delta {got}, expected {want}")
        time.sleep(0.4)  # window for an erroneous second count
        got = delta(before)
        assert got == want, f"{what}: delta drifted {want} -> {got}"

    # --- healthy Redis and memcached, then an admin purge: all stay 0 ------
    before = _l2_outcomes(ng)
    s, _, _ = fetch(ng.port, f"/l2/outcome-ok-{stamp}")
    assert s == 200
    s, _, _ = fetch(ng.port, f"/mc/outcome-ok-{stamp}")
    assert s == 200
    assert wait_for(lambda: redis.cli(
        "EXISTS", l2_key(f"/l2/outcome-ok-{stamp}")) == "1"), \
        "healthy write-through never reached Redis"
    assert wait_for(lambda: mc.exists(
        l2_key(f"/mc/outcome-ok-{stamp}", prefix="mc:"))), \
        "healthy write-through never reached memcached"
    settle(before, (0, 0, 0), "healthy redis + memcached cold fills")
    before = _l2_outcomes(ng)
    s, b, _ = fetch(ng.port, f"/_cache_l2?key=/l2/outcome-ok-{stamp}",
                    method="POST")
    assert s == 200 and json.loads(b)["purged"] == 1, f"purge: {s} {b}"
    assert wait_for(lambda: redis.cli(
        "EXISTS", l2_key(f"/l2/outcome-ok-{stamp}")) == "0")
    settle(before, (0, 0, 0), "admin purge (DEL) against healthy Redis")
    _purge_del_error_leg(ng, settle, stamp)

    # --- a failed GET whose request is served from L1 after all -----------
    # Ahead of the legs below so each of its legs is the first to go red
    # for the mutation that targets it. Its own port (redis_held_reply):
    # nginx's Redis keepalive pool is keyed by peer address, redis_ka_get()
    # hands out a pooled connection without probing it, and a pooled
    # connection leaves the pool only when the worker handles its
    # peer-close event (redis_ka_close_handler). stop() closes this peer's
    # accepted sockets, but on a shared port a later planted peer's op could
    # still draw one of them before nginx saw the close and get an EOF
    # instead of the planted reply.
    hold = _PlantedRedis(ng.port + PORT_OFFSETS["redis_held_reply"], "nil",
                         "ok")
    hold.start()
    try:
        _held_get_legs(ng, hold, stamp, settle)
    finally:
        hold.stop()
    held_replies = len(hold.replies)

    def held_quiet(what: str) -> None:
        """The stopped held-reply peer answered nothing after its legs."""
        late = hold.replies[held_replies:]
        assert not late, f"{what}: the stopped held-reply peer answered {late}"

    # --- connect backoff window: GET and SET skips, never a lookup error ---
    for loc, label, _drv in (("/l2backoff/", "redis", "redis"),
                             ("/mcbackoff/", "memcached", "memcached")):
        conn = http.client.HTTPConnection("127.0.0.1", ng.port,
                                          timeout=HTTP_TIMEOUT)
        try:
            # request 1 may pay the refused connect that arms the window
            s, _, _ = _fetch_keepalive(conn, f"{loc}arm-{stamp}")
            assert s == 200
            time.sleep(0.4)
            before = _l2_outcomes(ng)
            s, _, _ = _fetch_keepalive(conn, f"{loc}skip-{stamp}")
            assert s == 200, f"{label} backoff request: {s}"
            settle(before, (0, 0, 2),
                   f"{label} request inside the backoff window "
                   f"(GET skip + write-through SET skip)")
        finally:
            conn.close()

    # --- Vary marker GET: failure and backoff skips ------------------------
    # The marker GET counts as the request's L2 lookup and shares the
    # once-per-request latches with the object GET. Request 1's marker GET
    # pays the refused connect that arms the window: one lookup error, no
    # object GET, and its two write-through SETs (object and marker) skip.
    # The warm leg is marker-skip-only: a 1s-old L1 marker arms the
    # revalidation GET, which the open window skips, and the request is
    # served from the resident L1 node without any object GET or SET. The
    # cold leg skips both the marker GET and the object GET (one count) plus
    # its two write-through SETs. Accept-Language with v=al gives a real
    # variant split (a Vary: Accept-Encoding on an unencoded body does not).
    conn = http.client.HTTPConnection("127.0.0.1", ng.port,
                                      timeout=HTTP_TIMEOUT)
    try:
        lang = {"Accept-Language": "en"}
        warm = f"/avbackoff/warm-{stamp}?v=al"
        before = _l2_outcomes(ng)
        s, _, _ = _fetch_keepalive(conn, warm, lang)  # arms, fills L1
        assert s == 200
        settle(before, (1, 0, 2),
               "cold varied miss whose marker GET armed the window")
        time.sleep(0.8)  # marker age >= cache_turbo_vary_marker_revalidate
        before = _l2_outcomes(ng)
        s, _, h = _fetch_keepalive(conn, warm, lang)
        assert s == 200 and h.get("x-ct-status") == "HIT", \
            f"warm marker revalidation in the window: {s} {h}"
        settle(before, (0, 0, 1),
               "warm Vary marker hit whose revalidation GET was skipped")
        before = _l2_outcomes(ng)
        s, _, h = _fetch_keepalive(conn, f"/avbackoff/cold-{stamp}?v=al",
                                   lang)
        assert s == 200 and h.get("x-ct-status") != "HIT", \
            f"cold varied miss in the window: {s} {h}"
        settle(before, (0, 0, 3),
               "cold varied miss inside the window (marker GET + object GET "
               "skip once, object + marker write-through SET skips)")
    finally:
        conn.close()

    # --- lock-ON cold miss whose GET is refused (-NOPERM) ------------------
    # /coldl2/ parks on the L2 GET and then on the cross-node NX lock (the
    # lock SET still works), so the access handler re-enters from the top;
    # the lookup error must still be counted once per request (the
    # l2_miss_counted latch). A framed error reply arms no connect backoff.
    uri = f"/coldl2/outcome-noperm-{stamp}"
    redis.cli("ACL", "SETUSER", "default", "-get")
    try:
        before = _l2_outcomes(ng)
        s, _, _ = fetch(ng.port, uri)
        assert s == 200, f"refused-GET cold miss: {s}"
    finally:
        redis.cli("ACL", "SETUSER", "default", "+get")
    settle(before, (1, 0, 0), "lock-ON cold miss with a refused L2 GET")
    redis.cli("DEL", l2_key(uri), lock_key(uri))

    _launch_fail_legs(ng, settle, stamp)

    # --- planted Redis peer (one listener; modes switched per leg) ---------
    port = ng.port + PORT_OFFSETS["redis_dirty_reply"]
    peer = _PlantedRedis(port, "nil", "ok")
    peer.start()
    # One keepalive client connection pins every leg to a single worker. A
    # silent peer only fails soft (no connect backoff, so no backoff-skip on
    # the write-through SET) on a POOLED upstream connection; on a fresh one
    # the unanswered GET counts as an unconnected failure and arms the
    # window. Fresh client connections spread legs over workers and made the
    # GET-timeout leg depend on which worker had a pooled connection.
    pconn = http.client.HTTPConnection("127.0.0.1", ng.port,
                                       timeout=HTTP_TIMEOUT)
    try:
        # GET failures count once per request (the SET answers normally)
        for get_mode, what in (("garbage", "garbage GET reply"),
                               ("silent", "GET timeout")):
            peer.modes[b"GET"] = get_mode
            before = _l2_outcomes(ng)
            s, _, _ = _fetch_keepalive(
                pconn, f"/redisdirty/get-{get_mode}-{stamp}")
            assert s == 200
            held_quiet(f"Redis {what}")
            settle(before, (1, 0, 0), f"Redis {what}")

        # a failed write-through SET is a store error; the GET stays healthy
        peer.modes[b"GET"] = "nil"
        for set_mode, what in (("garbage", "garbage SET reply"),
                               ("silent", "SET timeout")):
            peer.modes[b"SET"] = set_mode
            before = _l2_outcomes(ng)
            s, _, _ = _fetch_keepalive(
                pconn, f"/redisdirty/set-{set_mode}-{stamp}")
            assert s == 200
            settle(before, (0, 1, 0), f"Redis {what}")

        # control: the same peer answering both normally counts nothing
        peer.modes[b"SET"] = "ok"
        before = _l2_outcomes(ng)
        s, _, _ = _fetch_keepalive(pconn, f"/redisdirty/clean-{stamp}")
        assert s == 200
        settle(before, (0, 0, 0), "Redis planted peer, well-formed replies")

        _avdirty_marker_legs(ng, pconn, peer, stamp, settle)
        held_quiet("planted-peer legs")
    finally:
        pconn.close()
        peer.stop()
    drain_origin(origin)


def test_l2_unlock_refused_is_logged(ng: Nginx, origin: Origin,
                                     redis: RedisServer) -> None:
    """CT-L2-UNLOCK-EVAL-SILENT: when Redis refuses the owner-checked unlock
    EVAL (an ACL user without +eval, or scripting disabled), the module says
    so at warn instead of leaving the lock to PX expiry in silence.

    /l2noeval/ logs in as an ACL user that may GET/SET but not EVAL. A store
    failure (injected in redis_set) makes the winner send the unlock EVAL,
    which Redis answers -NOPERM. The lock stays (PX expiry is the documented
    fallback) and error.log, at the harness's notice level, carries the warn
    line. Before the fix the only trace was an info-level reply line, below
    notice, so nothing was logged.

    Negative control: set the unlock's drain callback to NULL in
    redis_unlock() (redis.c); the log assertion fails."""
    redis.cli("ACL", "SETUSER", _L2LOCK_NOEVAL_USER, "reset", "on",
              "nopass", "~*", "&*", "+@all", "-eval", "-evalsha")
    node = _l2lock_node(ng, redis.port)
    node.write_config()
    node.config_test()
    node.start()
    log = node.root / "logs" / "error.log"
    want = "redis did not confirm a cross-node lock release"
    try:
        c = _FaultAlloc(node.port)
        uri, st, n = _fail_l2_set(c, redis, "/l2noeval/", "noeval")
        assert st == 200, f"set failure at N={n} must still serve: {st}"
        assert wait_for(lambda: want in log.read_text(errors="replace"),
                        timeout=2.0), \
            f"N={n}: the refused unlock EVAL left no warn line in {log}"
        pttl = int(redis.cli("PTTL", lock_key(uri)))
        assert pttl > 0, \
            f"N={n}: a refused EVAL cannot have released the lock: {pttl}"
        lines = [ln for ln in log.read_text(errors="replace").splitlines()
                 if want in ln]
        assert len(lines) == 1 and "[warn]" in lines[0], \
            f"wanted one warn line, got {lines}"
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()
        redis.cli("ACL", "DELUSER", _L2LOCK_NOEVAL_USER)
        drain_origin(origin)


def _acl_snapshot(ng: Nginx) -> dict:
    """Every channel an ACL refusal could surface on, read off zone aclz's
    stats: the zone l2_* / tag_index_drops counters and the summed vhost
    `redis` backend_errors reasons."""
    _, b, _ = fetch(ng.port, "/_cache_aclz")
    d = json.loads(b)
    snap = {k: int(d.get(k, 0)) for k in
            ("l2_lookup_errors", "l2_store_errors", "tag_index_drops")}
    snap["vhost_redis_errors"] = sum(
        int(n) for s in d.get("vhosts", [])
        for n in s["backend_errors"]["redis"].values())
    return snap


_ACL_LOG_RE = re.compile(r"\[(warn|error|crit|alert|emerg)\]|"
                         r"\[notice\].*cache_turbo")


def test_l2_redis_acl_least_privilege(ng: Nginx, origin: Origin,
                                      redis: RedisServer) -> None:
    """HG-L2-REDIS-ACL: the README's least-privilege Redis ACL user is exactly
    enough, and nothing more.

    The oracle is the README itself: redis_acl_template() extracts the
    documented `ACL SETUSER` line (only the password and prefix placeholders
    are substituted) and the test runs it.
      A. With the documented user every operation works end to end: store,
         L2 hit after an L1 drop, single-key PURGE, tag purge, ?all=1 purge,
         the tag-set EXPIRE, and the db=3 SELECT preamble; no leg may get a
         non-200 or partial admin reply.
      B. ACL DRYRUN: keys outside the prefix, pub/sub, FLUSHALL, CONFIG and
         KEYS are refused for that user.
      C. Per-command removal: dropping one listed command breaks the one
         operation that needs it (it is not decoration) AND the failure is
         visible (a zone counter, a vhost redis backend error, the admin reply
         or an error.log warn+/cache_turbo line), never silent. Every leg is
         collected, then asserted once, so one run names every defect.
    EVAL is skipped here: it is only sent after a failed store, which has no
    natural trigger; CT-L2-UNLOCK-EVAL-SILENT (test_l2_unlock_refused_is_logged,
    fault injection) covers the refused-EVAL path.

    Everything runs on a private node (_spawn_node, fresh worker), and the
    node is restarted before the -srem leg. The SREM warn is rate limited to
    one a minute per worker (redis_srem_done), and `--single-process` runs
    every request, of every earlier test and leg, in one worker: any SREM
    Redis did not confirm in the minute before (a tag-purge test, an earlier
    leg) would hold the -srem leg's warn back and make a working oracle read
    SILENT. A fresh worker has nothing armed.

    Negative control: drop +unlink from the README template; phase A (all
    operations work) fails. Drain callback of the SREM set to NULL in
    redis_srem_many(): the -srem leg reads SILENT. Rename only the README
    template user (or only the fixture `user=`): the test fails first with a
    message naming both users, not with an opaque AUTH error."""
    user, rules = redis_acl_template()
    assert user == REDIS_ACL_FIXTURE_USER, (
        f"README ACL template user {user!r} != fixture user "
        f"{REDIS_ACL_FIXTURE_USER!r} (nginx_config.REDIS_ACL_FIXTURE_USER): "
        "the README ACL template and the fixture user= must be renamed "
        "together")
    rules = [r.replace(">CHANGE-ME", ">aclpw").replace("~ct:*", "~ctacl:*")
             for r in rules]
    assert ">aclpw" in rules and "~ctacl:*" in rules, rules
    pfx, tagname = "ctacl:", "aclt"
    tkey = tag_key(tagname, pfx)
    log = ng.root.parent / "server-acl" / "logs" / "error.log"
    cmds = [r[1:] for r in rules if r.startswith("+")]

    def db3(*args: str) -> str:
        return redis.cli("-n", "3", *args)

    def key_in(uri: str) -> bool:
        return db3("EXISTS", l2_key(uri, pfx)) == "1"

    def prime(stem: str) -> str:
        s, body, _ = fetch(node.port, "/l2acl/" + stem)
        assert s == 200, f"prime {stem}: {s}"
        wait_for(lambda: key_in("/l2acl/" + stem), timeout=1.0)
        return body

    def admin(q: str) -> tuple[int, str]:
        s, b, _ = fetch(node.port, "/_cache_acl?" + q, method="POST")
        return s, b

    def reply_bad(s: int, b: str) -> bool:
        return s != 200 or json.loads(b).get("l2") not in (None, "complete")

    # Each leg runs one operation on fresh uri stems and returns
    # (took_effect, admin_reply_bad).
    def leg_get(n: str):
        body = prime(f"{n}g")
        # the prime's cross-node lock outlives the store (PX expiry); a
        # refused L2 GET would otherwise park the re-read on our own lock
        db3("DEL", lock_key(f"/l2acl/{n}g", pfx))
        s, _, _ = fetch(node.port, "/_cache_aclz?all=1", method="POST")
        assert s == 200, f"L1 drop: {s}"
        s, b2, h = fetch(node.port, f"/l2acl/{n}g")
        return (s == 200 and b2 == body and h.get("x-cache") == "HIT"), False

    def leg_set(n: str):
        fetch(node.port, f"/l2acl/{n}s")
        return wait_for(lambda: key_in(f"/l2acl/{n}s"), timeout=0.8), False

    def leg_del(n: str):
        prime(f"{n}d")
        s, _, _ = fetch_raw(node.port, f"/l2acl/{n}d", method="PURGE")
        return (wait_for(lambda: not key_in(f"/l2acl/{n}d"), timeout=0.8),
                s != 200)

    # sadd/expire drop the tag set first, so only this leg's store can
    # recreate it: an earlier leg's set (members, TTL) cannot pass for it.
    def leg_sadd(n: str):
        db3("DEL", tkey)
        prime(f"{n}a")
        return wait_for(lambda: db3("SCARD", tkey) not in ("0", ""),
                        timeout=0.8), False

    def leg_expire(n: str):
        db3("DEL", tkey)
        prime(f"{n}e")
        return wait_for(lambda: int(db3("PTTL", tkey) or -1) > 0,
                        timeout=0.8), False

    def leg_tag(n: str):
        stems = [f"{n}t1", f"{n}t2"]
        for u in stems:
            prime(u)
        s, b = admin(f"tag={tagname}")
        gone = wait_for(lambda: not any(key_in("/l2acl/" + u) for u in stems)
                        and db3("EXISTS", tkey) == "0", timeout=0.8)
        return gone, reply_bad(s, b)

    def leg_all(n: str):
        prime(f"{n}x")
        s, b = admin("all=1")
        return (wait_for(lambda: not key_in(f"/l2acl/{n}x"), timeout=0.8),
                reply_bad(s, b))

    def leg_select(n: str):
        fetch(node.port, f"/l2acl/{n}q")
        return wait_for(lambda: key_in(f"/l2acl/{n}q"), timeout=0.8), False

    legs = {"get": leg_get, "set": leg_set, "del": leg_del, "sadd": leg_sadd,
            "expire": leg_expire, "unlink": leg_tag, "srem": leg_tag,
            "sscan": leg_tag, "scan": leg_all, "select": leg_select}
    # eval: no natural trigger, see the docstring. Only a listed command
    # without a leg is drift here; a leg whose command the template lacks is
    # left to phase A, which must then fail (the negative control).
    extra = sorted(set(cmds) - set(legs) - {"eval"})
    assert not extra, f"README lists commands no leg exercises: {extra}"

    def run_leg(cmd: str, n: str) -> tuple[bool, bool, bool]:
        """(took_effect, noticed, admin_bad) for one leg."""
        snap0 = _acl_snapshot(node)
        off = _errlog_window_start(node)
        ok, admin_bad = legs[cmd](n)
        time.sleep(0.4)
        snap1 = _acl_snapshot(node)
        with log.open("rb") as f:
            f.seek(off)
            tail = f.read().decode("utf-8", errors="replace")
        loglines = [ln for ln in tail.splitlines()
                    if _ACL_LOG_RE.search(ln) and "cache_turbo" in ln
                    and "recovered" not in ln]
        return ok, (admin_bad or bool(loglines) or snap1 != snap0), admin_bad

    redis.cli("ACL", "SETUSER", user, *rules)
    problems: list[str] = []
    node = _spawn_node(ng, "server-acl", PORT_OFFSETS["l2_acl_node"])
    try:
        # B. key and command isolation (server-side, no nginx involved)
        def dry(*cmd: str) -> bool:
            return "OK" in redis.cli("ACL", "DRYRUN", user, *cmd)
        if not dry("GET", pfx + "x"):
            problems.append("B: documented user cannot GET its own prefix")
        for cmd in (("GET", "other:x"), ("SET", "other:x", "1"),
                    ("PUBLISH", "ch", "m"), ("SUBSCRIBE", "ch"),
                    ("FLUSHALL",), ("KEYS", "*"), ("CONFIG", "GET", "*"),
                    ("INFO",)):
            if dry(*cmd):
                problems.append(f"B: ACL DRYRUN allows {cmd}")

        # A. every operation works through the documented user
        db3("FLUSHDB")
        for cmd in ("get", "set", "del", "sadd", "expire", "unlink", "scan",
                    "select"):
            ok, _, a_bad = run_leg(cmd, f"a{cmd}")
            if not ok:
                problems.append(f"A: {cmd} leg did not work as the "
                                f"documented ACL user")
            if a_bad:
                # a non-200 or partial admin reply with the documented user
                problems.append(f"A: {cmd} leg got a failed or partial "
                                f"admin reply as the documented ACL user")

        # C. remove each listed command in turn
        for cmd in cmds:
            if cmd == "eval":
                continue
            redis.cli("ACL", "SETUSER", user, "-" + cmd)
            try:
                if cmd == "srem":
                    node.stop()       # fresh worker: no armed SREM rate limit
                    node.start()
                db3("FLUSHDB")
                ok, noticed, _ = run_leg(cmd, f"c{cmd}")
            finally:
                redis.cli("ACL", "SETUSER", user, "+" + cmd)
            if ok:
                problems.append(f"C: -{cmd} did not break its operation "
                                f"(template lists a command it does not need)")
            if not noticed:
                problems.append(f"C: -{cmd} refusal is SILENT (no zone "
                                f"counter, vhost redis error, admin reply "
                                f"or error.log line moved)")
    finally:
        try:
            node.stop()
        finally:
            redis.cli("ACL", "DELUSER", user)
            db3("FLUSHDB")
            drain_origin(origin)
    assert not problems, "\n".join(problems)


def test_purge_all_clears_l2(ng: Nginx, origin: Origin,
                             redis: RedisServer) -> None:
    """v4-2: POST ?all=1 on an L2-aware admin endpoint clears the whole L2
    keyspace (SCAN MATCH <prefix>* + DEL), so a purged object cannot be refilled
    from Redis on the next miss. Pre-v4-2 ?all=1 emptied L1 only."""
    uri = "/l2/purgeall"
    redis.cli("DEL", l2_key(uri))

    s, body_a, h = fetch(ng.port, uri)             # miss -> origin -> L1 + L2
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "1"), \
        "write-through never reached L2"
    _, _, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT", "should be an L1 hit before purge"

    # all-purge via the L2-aware admin endpoint
    s, b, _ = fetch(ng.port, "/_cache_l2?all=1", method="POST")
    assert s == 200 and "purged" in json.loads(b), f"all-purge result: {s} {b}"

    # the L2 entry must actually be gone (SCAN+DEL fired, fire-and-forget)
    assert wait_for(lambda: redis.cli("EXISTS", l2_key(uri)) == "0"), \
        "?all=1 did not clear the entry from L2 (v4-2 regression)"

    # next read is a true miss to a NEW origin generation, not an L2 refill
    origin_before = origin.hits_for("purgeall")
    s, body_b, h3 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h3, \
        f"post-all-purge read should miss to origin, got {h3.get('x-cache')}"
    assert origin.hits_for("purgeall") == origin_before + 1, \
        "origin was not consulted after all-purge (L2 still served)"
    assert body_b != body_a, "post-purge body should be a fresh generation"


def test_purge_all_escapes_redis_prefix_glob(ng: Nginx,
                                             redis: RedisServer) -> None:
    """SCAN MATCH must treat glob metacharacters in the configured prefix
    literally. Purging prefix 'ct*:' deletes 'ct*:owned' but not 'ctX:foreign'."""
    owned = f"ct*:owned:{time.time_ns()}"
    foreign = owned.replace("ct*:", "ctX:", 1)
    redis.cli("-n", "0", "SET", owned, "owned")
    redis.cli("-n", "0", "SET", foreign, "foreign")

    s, b, _ = fetch(ng.port, "/_cache_l2glob?all=1", method="POST")
    assert s == 200 and "purged" in json.loads(b), \
        f"glob-prefix all-purge failed: {s} {b}"

    # The walk waits for each page's UNLINK reply before it answers, so a 200
    # means the matched keys are gone. The polls below only give margin.
    assert wait_for(lambda: redis.cli("-n", "0", "EXISTS", owned) == "0",
                    timeout=10.0), \
        "literal glob-prefix key was not purged (waited 10s after the 200)"

    # Assert the forbidden transition NEVER happens across a window wider than
    # the 250ms redis op timeout, rather than sampling once.
    assert not wait_for(lambda: redis.cli("-n", "0", "EXISTS", foreign) == "0",
                        timeout=1.5), \
        "glob prefix widened SCAN and deleted an unrelated key"
    redis.cli("-n", "0", "DEL", foreign)


def _scan_fill(redis: RedisServer, n: int, tag: str) -> None:
    """Pipeline n `ctscan:` keys onto one socket. One redis-cli per key would
    be ~n process spawns; the SCAN-walk tests need thousands of keys, so the
    SETs go out as a single RESP pipeline and only the reply count is checked."""
    with socket.create_connection(("127.0.0.1", redis.port), 5) as s:
        s.settimeout(20)
        # The scan endpoints are configured with db=7; this raw socket starts on
        # db 0, so it must SELECT the same db or the walk sees nothing.
        s.sendall(b"*2\r\n$6\r\nSELECT\r\n$1\r\n7\r\n")
        if not s.recv(4096).startswith(b"+OK"):
            raise RuntimeError("redis SELECT 7 failed")
        # Chunked, and each chunk's replies are drained before the next is sent:
        # one giant sendall() can deadlock against a peer that stops reading
        # once ITS output buffer to us is full.
        for base in range(0, n, 500):
            batch = range(base, min(base + 500, n))
            cmd = bytearray()
            for i in batch:
                args = (b"SET", f"ctscan:{tag}:{i}".encode(), b"v",
                        b"EX", b"300")
                cmd += b"*%d\r\n" % len(args)
                for a in args:
                    cmd += b"$%d\r\n%s\r\n" % (len(a), a)
            s.sendall(cmd)
            buf = b""
            while buf.count(b"\r\n") < len(batch):
                chunk = s.recv(65536)
                if not chunk:
                    raise RuntimeError("redis closed mid-pipeline")
                buf += chunk


def _scan_purge(ng: Nginx, loc: str) -> tuple[int, dict]:
    """POST an ?all=1 all-purge at `loc` and return (status, parsed JSON)."""
    s, b, _ = fetch(ng.port, f"{loc}?all=1", method="POST")
    return s, json.loads(b)


def test_scan_walk_pool_is_o1_in_pages(ng: Nginx, redis: RedisServer) -> None:
    """AUD-SCAN1 (a): the SCAN-based L2 all-purge must hold a CONSTANT amount of
    memory regardless of how many SCAN pages the walk takes.

    read_scan drove the whole cursor loop off ONE op pool: every page allocated
    a fresh keys array, a rebuilt SCAN command and (on a big reply) a doubled
    receive buffer out of it, and `op->rlen = 0` reset only the LENGTH -- nothing
    was released until the walk ended. A large keyspace therefore grew the worker
    monotonically for the whole purge.

    The oracle is `scan_pool_blocks` (TEST_FAULTS-only): the live pool blocks the
    walk still holds when it finishes. Two purges of the SAME keyspace shape, one
    short walk and one an order of magnitude longer, must report the same figure.
    Asserting an absolute number would be brittle across pool tunings and
    NGX_DEBUG_PALLOC builds; asserting that it does not TRACK page count is the
    actual property, and it is the one that fails when the per-page pool is
    removed (blocks then rise by at least one large block per page).

    No test drove a multi-page SCAN walk at all before this one -- the archived
    purge tests all fit inside a single COUNT 256 page."""
    # FLUSHDB, not a KEYS/DEL sweep: deleting keys leaves the db's hash table
    # sized for the biggest fill it ever held, and SCAN COUNT walks BUCKETS, so
    # a stale oversized table makes a 5-key walk span many pages.
    redis.cli("-n", "7", "FLUSHDB")

    _scan_fill(redis, 300, "small")
    s, small = _scan_purge(ng, "/_cache_scanwalk")
    assert s == 200, f"short walk should complete: {s} {small}"
    assert "l2" not in small, f"short walk reported incomplete: {small}"

    _scan_fill(redis, 6000, "big")
    s, big = _scan_purge(ng, "/_cache_scanwalk")
    assert s == 200, f"long walk should complete: {s} {big}"
    assert "l2" not in big, f"long walk reported incomplete: {big}"

    # The comparison is only meaningful if the two walks really differ in
    # length. Without this the blocks assertion is vacuous: two one-page walks
    # hold the same memory whether or not the pool is rotated.
    assert big["scan_pages"] >= small["scan_pages"] + 8, \
        f"the two walks were not different lengths: {small} vs {big}"

    # +2 of slack, not 0: the reply buffer is only re-grown on a page whose
    # reply exceeds 4 pagesize, so the two walks can legitimately differ by a
    # block or two. Pre-fix the gap is >= one block PER EXTRA PAGE.
    assert big["scan_pool_blocks"] <= small["scan_pool_blocks"] + 2, \
        ("AUD-SCAN1: walk memory tracks page count -- "
         f"{small['scan_pages']} pages held {small['scan_pool_blocks']} blocks, "
         f"{big['scan_pages']} pages held {big['scan_pool_blocks']}")


def test_all_purge_reports_l2_unavailable_when_backend_is_down(
        ng: Nginx, redis: RedisServer) -> None:
    """AUD-PURGE-HONESTY1: an all-purge whose L2 walk never STARTS must not
    answer a bare success.

    scan_del returning NGX_ERROR (connect refused, L2 never reached) used to
    fall through to the synchronous 200 {"purged":<L1 count>} -- on the wire
    that is indistinguishable from a purge that emptied both tiers. An operator
    purging before a config rollout reads 200 and believes L2 is empty; it is
    entirely intact. Same dishonesty class as AUD-SCAN1, which #174 fixed for
    the walk that STARTS and ends early. The reply is 503 plus an explicit
    "l2":"unavailable": nothing was walked at all.

    Two claims, and the first keeps the second from being vacuous:

      1. NEGATIVE CONTROL -- the SAME request shape against a LIVE L2
         (/_cache_scanwalk) answers 200 with no "l2" key. An endpoint that
         reported unavailable unconditionally would satisfy claim 2 while
         breaking every healthy purge.
      2. Against the dead backend the reply is 503 AND carries
         "l2":"unavailable". Asserting only "not 200" would pass on any
         unrelated error path (a 404 from a misspelled location, a 400 from a
         rejected arg), so both status and field are pinned.

    "purged" must still be present and numeric in the failure body: L1 really
    was purged, and dropping the count would understate what happened."""
    # 1. control: identical request shape, live backend
    redis.cli("-n", "7", "FLUSHDB")
    _scan_fill(redis, 5, "down-ctrl")
    s_ok, ok = _scan_purge(ng, "/_cache_scanwalk")
    assert s_ok == 200, f"control purge against a LIVE L2 failed: {s_ok} {ok}"
    assert "l2" not in ok, f"control purge reported an L2 problem: {ok}"
    redis.cli("-n", "7", "FLUSHDB")

    # 2. the claim: L2 down, nothing walked
    s, down = _scan_purge(ng, "/_cache_scandown")
    assert s == 503, \
        f"purge with L2 down must not report success: {s} {down}"
    assert down.get("l2") == "unavailable", \
        f"purge with L2 down did not disclose the L2 state: {down}"
    # "unavailable" must mean literally nothing was walked -- if a page had been
    # consumed, part of L2 WOULD be purged and "incomplete" is the honest word.
    assert down.get("scan_pages") == 0, \
        f"reported unavailable after walking pages: {down}"
    assert isinstance(down.get("purged"), int), \
        f"failure body dropped the L1 purge count: {down}"


def test_scan_walk_page_cap_reports_incomplete(ng: Nginx,
                                               redis: RedisServer) -> None:
    """AUD-SCAN1 (b): read_scan used to terminate ONLY on cursor "0". A backend
    that never returns it (broken, hostile, or simply a keyspace larger than the
    walk can finish) looped forever -- the per-page read timeout does not bound
    the walk, because each page's write re-arms the timer.

    The walk is now capped. Two claims, and the first is what keeps the second
    from being vacuous:

      1. NEGATIVE CONTROL -- a keyspace that fits inside the cap completes
         normally at the SAME endpoint (200, no "l2" key). A cap that fired on
         every purge would satisfy claim 2 while destroying the feature.
      2. Past the cap the request FINALIZES (no hang) and reports the purge as
         INCOMPLETE with a non-2xx status -- never as a success. Silently
         truncating and answering 200 would trade the memory bug for a
         correctness bug: the operator is told L2 is empty when it is not."""
    # FLUSHDB, not a KEYS/DEL sweep: deleting keys leaves the db's hash table
    # sized for the biggest fill it ever held, and SCAN COUNT walks BUCKETS, so
    # a stale oversized table makes a 5-key walk span many pages.
    redis.cli("-n", "7", "FLUSHDB")

    # 1. under the cap -> ordinary completion
    _scan_fill(redis, 5, "cap-ok")
    s, ok = _scan_purge(ng, "/_cache_scancap")
    assert s == 200, f"a walk inside the cap must complete: {s} {ok}"
    assert "l2" not in ok, f"cap fired on a one-page walk: {ok}"

    # 2. past the cap -> abandoned, reported INCOMPLETE
    _scan_fill(redis, 6000, "cap-over")
    s, over = _scan_purge(ng, "/_cache_scancap")
    assert s == 500, f"an abandoned purge must not report success: {s} {over}"
    assert over.get("l2") == "incomplete" and over.get("reason") == "page-cap", \
        f"abandoned purge did not report the page cap: {over}"
    assert over["scan_pages"] == 2, \
        f"walk did not stop AT the cap (2 pages): {over}"

    # The abandoned walk must have left L2 partially populated -- that is the
    # state the INCOMPLETE report exists to disclose. If everything were gone,
    # the report would be describing a purge that actually finished.
    assert int(redis.cli("-n", "7", "EVAL",
                         "return #redis.call('KEYS','ctscan:*')",
                         "0") or 0) > 0, \
        "cap-abandoned purge somehow emptied the keyspace"

    redis.cli("-n", "7", "FLUSHDB")


def test_scan_walk_del_many_failure_reports_incomplete(
        ng: Nginx, redis: RedisServer) -> None:
    """GRIND-C6-READSCAN: an ?all=1 page whose UNLINK is never sent (OOM,
    armed connect backoff) must end the walk as incomplete, not as a clean
    purge over objects that are still in L2.

      1. Control: the same request against /_cache_scanwalk completes at 200
         with no "l2" key, so claim 2 is what tells the two apart.
      2. /_cache_scandelfail (cache_turbo_test_scan_del_fail) makes every
         page's UNLINK fail to launch while SCAN keeps talking to a live
         Redis: 500, "l2":"incomplete", reason "error" (not "page-cap" or
         "deadline"), and the keys are still there."""
    redis.cli("-n", "7", "FLUSHDB")

    # 1. control: identical request shape, the UNLINK is sent for real.
    _scan_fill(redis, 5, "delfail-ctrl")
    s_ok, ok = _scan_purge(ng, "/_cache_scanwalk")
    assert s_ok == 200, f"control purge with a working UNLINK failed: {s_ok} {ok}"
    assert "l2" not in ok, f"control purge reported an L2 problem: {ok}"
    redis.cli("-n", "7", "FLUSHDB")

    # 2. the claim: the UNLINK launch fails on every page.
    _scan_fill(redis, 5, "delfail-over")
    s, over = _scan_purge(ng, "/_cache_scandelfail")
    assert s == 500, \
        f"a purge whose UNLINK never launched must not report success: {s} {over}"
    assert over.get("l2") == "incomplete" and over.get("reason") == "error", \
        f"the failed UNLINK did not disclose the incomplete walk: {over}"
    assert over.get("scan_pages", 0) >= 1, \
        f"walk aborted before consuming even one page: {over}"
    assert isinstance(over.get("purged"), int), \
        f"failure body dropped the L1 purge count: {over}"

    # The walk never dropped anything (no UNLINK was sent), so
    # every key this fixture wrote must still be present -- proving the
    # INCOMPLETE report is honest, not merely present.
    assert int(redis.cli("-n", "7", "EVAL",
                         "return #redis.call('KEYS','ctscan:delfail-over:*')",
                         "0") or 0) == 5, \
        "a purge without UNLINK unexpectedly removed keys it never UNLINKed"

    redis.cli("-n", "7", "FLUSHDB")


def test_scan_walk_deadline_reports_incomplete(ng: Nginx,
                                               redis: RedisServer) -> None:
    """S231-L2-SCANTIME: SCAN_MAX_PAGES bounds MEMORY, not TIME -- each page's
    read re-arms redis_timeout (redis.c:1766), so a backend that always hands
    back a non-zero cursor just under that timeout can park a purge request for
    up to SCAN_MAX_PAGES pages (hours), never tripping the page cap. A
    wall-clock deadline across the WHOLE walk, checked at every page boundary
    alongside the page cap, closes that gap.

    Oracle: this must NOT be "the purge finished" or "the request returned" --
    an ordinary fast SCAN reproduces both. The observable marker unique to this
    path is reason=="deadline" in the failure body (page-cap abandonment
    reports reason=="page-cap" at the same status/l2 values -- see
    test_scan_walk_page_cap_reports_incomplete). Two claims:

      1. NEGATIVE CONTROL -- a keyspace that crosses a held page boundary
         against /_cache_scandeadlineoff (scan_deadline=0, disabled) completes
         normally: 200, no "l2" key. Proves the deadline check itself, not
         some other abort path, is what fires below.
      2. Against /_cache_scandeadline (scan_deadline=5ms, with a 40ms hold at
         every page boundary) the walk is abandoned with reason=="deadline",
         distinct from "page-cap", at fewer than SCAN_MAX_PAGES pages.

    ⚠ Why the hold exists, and why a bare "unmeetable" 1ms deadline was NOT
    enough (this test was CI-red / locally-green until 2026-08-18): the walk's
    cursor==0 completion return (redis.c:3191) sits BEFORE the deadline check
    (redis.c:3213), so a walk that reaches the end of the keyspace NEVER
    evaluates the deadline. 6000 keys at SCAN COUNT 256 (redis.c:1820) complete
    in ~24 pages, and ngx_current_msec is nginx's CACHED clock -- so on a fast
    runner the whole walk could finish inside one tick and answer 200 with
    scan_pages==24, which is exactly the failure that was seen. The 40ms
    per-page hold makes a non-final boundary outlive the deadline on any
    runner. Do NOT "fix" a recurrence by widening the deadline: that disables
    the oracle ([[feedback-widening-shared-timeout-disables-oracle]]). The knob
    to move is the hold."""
    redis.cli("-n", "7", "FLUSHDB")

    # 1. negative control: deadline disabled, a keyspace that still crosses a
    # held page boundary, same location shape -> ordinary completion.
    # Sized small on purpose: the hold blocks the worker inside the SCAN read
    # handler while the 2s read timer runs, so a full ~24-page control walk
    # would burn ~1s of that budget for no extra proof.
    _scan_fill(redis, 400, "dl-ctrl")
    s_off, off = _scan_purge(ng, "/_cache_scandeadlineoff")
    assert s_off == 200, f"deadline=0 must not abort a normal walk: {s_off} {off}"
    assert "l2" not in off, f"disabled deadline still reported an L2 problem: {off}"
    redis.cli("-n", "7", "FLUSHDB")

    # 2. the claim: an unmeetable wall-clock deadline aborts the walk.
    _scan_fill(redis, 6000, "dl-over")
    s, over = _scan_purge(ng, "/_cache_scandeadline")
    assert s == 500, f"a deadline-abandoned purge must not report success: {s} {over}"
    assert over.get("l2") == "incomplete" and over.get("reason") == "deadline", \
        f"deadline abort did not report reason=deadline: {over}"
    # Distinct from the page-cap path: this location never lowers the page cap,
    # so an abort at a small page count can only be explained by the deadline.
    assert 0 < over.get("scan_pages", 0) < 100, \
        f"walk did not abort quickly on the deadline: {over}"
    assert isinstance(over.get("purged"), int), \
        f"failure body dropped the L1 purge count: {over}"

    # The abandoned walk must have left L2 partially populated, same disclosure
    # contract as the page-cap path.
    assert int(redis.cli("-n", "7", "EVAL",
                         "return #redis.call('KEYS','ctscan:*')",
                         "0") or 0) > 0, \
        "deadline-abandoned purge somehow emptied the keyspace"

    redis.cli("-n", "7", "FLUSHDB")


# --------------------------------------------------------------------------- #
# Client aborts while parked on L2 (CT-RESUME-FINALIZE-UAF).
# --------------------------------------------------------------------------- #

def _redis_get_abort_site(redis: RedisServer) -> AbortSite:
    """Redis GET park: redis_get() takes r->main->count++, get_finish() resumes.

    A cold node parks twice for one hit: first on the vary marker's own L2 copy
    (ngx_http_cache_turbo_marker_hash folds "\\x1fvarymark" into the key), then
    on the object. The reply ending the second park is what serves the client.
    """
    def resp_get(key: str) -> bytes:
        raw = key.encode()
        return b"*2\r\n$3\r\nGET\r\n$%d\r\n%s\r\n" % (len(raw), raw)

    return AbortSite(
        name="rget",
        upstream=redis.port,
        directives="cache_turbo_redis 127.0.0.1:{proxy_port} prefix=ct: timeout=2s;",
        anchor=lambda rig, uri: ProxyAnchor(rig.proxy, [
            resp_get(l2_key(uri + "\x1fvarymark")), resp_get(l2_key(uri))]),
        stored=lambda uri: redis.cli("EXISTS", l2_key(uri)) == "1",
        # The lock too: priming took it, and a leftover would make priming this
        # uri again lose the lock and wait out its TTL.
        forget=lambda uri: redis.cli("DEL", l2_key(uri), lock_key(uri)),
    )


def test_l2_stale_park_resume_redis_get(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """BP-B2: a completion stamped one generation behind the live park is
    dropped by the park-generation check (TEST_FAULTS tripwire), not delivered.

    X-CT-Test-Stale-Park makes redis_get() complete a decoy op, stamped
    one generation behind, through get_finish() right after each launch. A
    cold node parks twice for one hit (vary marker, then object), so the
    tripwire fires twice: exactly two "stale park resume redis_get" alerts.
    The live ops still resume the request: 200 HIT with the primed body. The
    next URI, without the header, is a clean HIT and logs nothing new."""
    site = _redis_get_abort_site(redis)
    with AbortRig(ng, site, "stale", 2) as rig:
        uri, clean_uri = rig.uris
        assert not rig.node.fatal_lines(), (
            f"alerts before the injection: {rig.node.fatal_lines()}")
        status, headers, body = Http1Client(
            rig.node.port, uri,
            headers={"X-CT-Test-Stale-Park": "1"}).read_response()
        assert status == 200, f"{uri}: status {status}"
        assert headers.get("x-cache") == site.served, (
            f"{uri}: X-Cache={headers.get('x-cache')}, wanted {site.served}")
        assert body == rig.bodies[uri], f"{uri}: body {body!r} is not the primed one"

        fatal = rig.node.fatal_lines()
        needle = "stale park resume redis_get"
        assert len(fatal) == 2 and all(needle in ln for ln in fatal), (
            f"wanted exactly two {needle!r} alerts (vary-marker park and "
            f"object park), got {fatal}")

        status, headers, body = Http1Client(rig.node.port, clean_uri).read_response()
        assert status == 200 and headers.get("x-cache") == site.served, (
            f"{clean_uri}: {status} X-Cache={headers.get('x-cache')}")
        assert body == rig.bodies[clean_uri], f"{clean_uri}: wrong body"
        assert rig.node.fatal_lines() == fatal, (
            f"new alerts on the clean request: "
            f"{rig.node.fatal_lines()[len(fatal):]}")


def test_l2_abort_fixture_parks(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_parks_test(
        ng, origin, _redis_get_abort_site(redis), parks=2,
        parked_lines=lambda uri: [f'parked on L2 vary-marker GET "{uri}"',
                                  f'parked on L2 GET "{uri}"'])


def test_l2_abort_redis_get_http1_rst_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_rst", "before")


def test_l2_abort_redis_get_http1_rst_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_rst", "after")


def test_l2_abort_redis_get_http1_rst_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_rst", "boundary")


def test_l2_abort_redis_get_http1_fin_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_fin", "before")


def test_l2_abort_redis_get_http1_fin_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_fin", "after")


def test_l2_abort_redis_get_http1_fin_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "http1_fin", "boundary")


def test_l2_abort_redis_get_h2_rst_stream_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_rst_stream", "before")


def test_l2_abort_redis_get_h2_rst_stream_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_rst_stream", "after")


def test_l2_abort_redis_get_h2_rst_stream_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_rst_stream", "boundary")


def test_l2_abort_redis_get_h2_close_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_close", "before")


def test_l2_abort_redis_get_h2_close_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_close", "after")


def test_l2_abort_redis_get_h2_close_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_get_abort_site(redis), "h2_close", "boundary")


def test_l2_abort_redis_get_clean_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _redis_get_abort_site(redis), "http1")


def test_l2_abort_redis_get_clean_http2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _redis_get_abort_site(redis), "http2")


def _memcached_get_abort_site(mc: MemcachedServer) -> AbortSite:
    """Memcached GET park: same two parks as Redis, through mc_get_finish()."""
    def text_get(uri: str) -> bytes:
        return b"get %s\r\n" % l2_key(uri, prefix="mc:").encode()

    return AbortSite(
        name="mcget",
        upstream=mc.port,
        directives="cache_turbo_memcached 127.0.0.1:{proxy_port} prefix=mc: timeout=2s;",
        anchor=lambda rig, uri: ProxyAnchor(rig.proxy, [
            text_get(uri + "\x1fvarymark"), text_get(uri)]),
        stored=lambda uri: mc.exists(l2_key(uri, prefix="mc:")),
        forget=lambda uri: mc.command(
            b"delete %s\r\n" % l2_key(uri, prefix="mc:").encode()),
    )


def test_l2_abort_memcached_get_parks(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_parks_test(
        ng, origin, _memcached_get_abort_site(mc), parks=2,
        parked_lines=lambda uri: [f'parked on L2 vary-marker GET "{uri}"',
                                  f'parked on L2 GET "{uri}"'])


def test_l2_abort_memcached_get_http1_rst_before(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_rst", "before")


def test_l2_abort_memcached_get_http1_rst_after(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_rst", "after")


def test_l2_abort_memcached_get_http1_rst_boundary(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_rst", "boundary")


def test_l2_abort_memcached_get_http1_fin_before(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_fin", "before")


def test_l2_abort_memcached_get_http1_fin_after(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_fin", "after")


def test_l2_abort_memcached_get_http1_fin_boundary(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "http1_fin", "boundary")


def test_l2_abort_memcached_get_h2_rst_stream_before(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_rst_stream", "before")


def test_l2_abort_memcached_get_h2_rst_stream_after(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_rst_stream", "after")


def test_l2_abort_memcached_get_h2_rst_stream_boundary(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_rst_stream", "boundary")


def test_l2_abort_memcached_get_h2_close_before(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_close", "before")


def test_l2_abort_memcached_get_h2_close_after(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_close", "after")


def test_l2_abort_memcached_get_h2_close_boundary(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_abort_test(ng, origin, _memcached_get_abort_site(mc), "h2_close", "boundary")


def test_l2_abort_memcached_get_clean_http1(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_clean_test(ng, origin, _memcached_get_abort_site(mc), "http1")


def test_l2_abort_memcached_get_clean_http2(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_clean_test(ng, origin, _memcached_get_abort_site(mc), "http2")


def _redis_lock_abort_site(redis: RedisServer,
                           timeout: str = "2s") -> AbortSite:
    """Redis lock park: a stale L1 entry wins the refresh dice, redis_lock() takes
    r->main->count++, lock_finish() resumes. A peer holds the lock, so SET NX
    answers nil, this node loses and serves stale, which is what writes to the
    dead client. The park is the only one, and the only backend command.

    The dice is what would make this flaky. should_refresh() compares
    elapsed/window * beta with a random number, and elapsed counts whole seconds
    past fresh_until, so it is 0 at first and then can never win. Beta 100000
    over the 60s window beats the dice outright from elapsed 1, which the stale
    wait below guarantees for every key; /lock/'s beta 5000 over 6s would lose
    about one roll in six there.

    The window is the origin's stale-while-revalidate=60 ("swrwide" in the name).
    The keys run one after the other from one priming, and a key whose window has
    closed goes to L2 and the origin and never sends SET NX. stale_mult stops at
    8, so with valid 1s it leaves 7s, which a host that stalls for a few seconds
    uses up. The peer's lock outlives the window.
    """
    def resp_set_nx(uri: str) -> bytes:
        raw = lock_key(uri).encode()
        return b"*6\r\n$3\r\nSET\r\n$%d\r\n%s\r\n" % (len(raw), raw)

    valid_s = 1

    def go_stale_and_lose_lock(rig: AbortRig) -> None:
        # Wait to a clock-second deadline, not a fixed span. The store
        # (shm_store_locked) sets fresh_until = ngx_time() + valid_s, and
        # ngx_http_cache_turbo_should_refresh
        # (src/ngx_http_cache_turbo_swr.c:99) rolls elapsed = ngx_time() -
        # fresh_until in whole seconds. Every key's L1 store runs before its
        # L2 SET (body_filter_store_tail), and _prime
        # saw each L2 key before calling us, so each store's ngx_time() is at
        # most floor(t_ref). Once time.time() reaches floor(t_ref) + valid_s + 1,
        # every later request wakes nginx from epoll_wait, so ngx_time() is at
        # least that second and elapsed >= 1 for every key, whatever second
        # the store fell in and however slow the host is. A slow host only
        # adds to elapsed. The loop re-reads the wall clock, the one both
        # sides use, so no margin carries the proof; the 0.02s keeps the
        # deadline off the exact second edge.
        t_ref = time.time()
        deadline = math.floor(t_ref) + valid_s + 1 + 0.02
        while (left := deadline - time.time()) > 0:
            time.sleep(left)
        for uri in rig.uris:
            redis.cli("SET", lock_key(uri), "peer-node", "PX", "60000")

    return AbortSite(
        name="rlock-swrwide",
        upstream=redis.port,
        directives="""cache_turbo_redis 127.0.0.1:{proxy_port} prefix=ct: timeout=%s;
            cache_turbo_beta 100000;
            cache_turbo_lock off;""" % timeout,
        anchor=lambda rig, uri: ProxyAnchor(rig.proxy, [resp_set_nx(uri)]),
        stored=lambda uri: redis.cli("EXISTS", l2_key(uri)) == "1",
        forget=lambda uri: redis.cli("DEL", l2_key(uri), lock_key(uri)),
        valid=f"{valid_s}s",
        served="STALE",
        arrange=go_stale_and_lose_lock,
    )


def test_l2_abort_redis_lock_parks(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_parks_test(
        ng, origin, _redis_lock_abort_site(redis), parks=1,
        parked_lines=lambda uri: [f'parked on L2 lock NX "{uri}"'])


def test_l2_abort_redis_lock_http1_rst_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_rst", "before")


def test_l2_abort_redis_lock_http1_rst_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_rst", "after")


def test_l2_abort_redis_lock_http1_rst_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_rst", "boundary")


def test_l2_abort_redis_lock_http1_fin_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_fin", "before")


def test_l2_abort_redis_lock_http1_fin_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_fin", "after")


def test_l2_abort_redis_lock_http1_fin_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "http1_fin", "boundary")


def test_l2_abort_redis_lock_h2_rst_stream_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_rst_stream", "before")


def test_l2_abort_redis_lock_h2_rst_stream_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_rst_stream", "after")


def test_l2_abort_redis_lock_h2_rst_stream_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_rst_stream", "boundary")


def test_l2_abort_redis_lock_h2_close_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_close", "before")


def test_l2_abort_redis_lock_h2_close_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_close", "after")


def test_l2_abort_redis_lock_h2_close_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _redis_lock_abort_site(redis), "h2_close", "boundary")


def test_l2_abort_redis_lock_clean_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _redis_lock_abort_site(redis), "http1")


def test_l2_abort_redis_lock_clean_http2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _redis_lock_abort_site(redis), "http2")


def _cold_wait_abort_site(origin: Origin,
                          first_wake_on_grid: bool = False) -> AbortSite:
    """Cold-wait park, no L2: a slow leader holds the cold-miss claim, so the
    next request for the key parks in cold_wait() (count++ and a short timer,
    5 to 50ms) and cold_wait_timeout() resumes it until the fill lands, then
    serves from L1. Nothing is primed: the park needs a miss.

    One leader and one aborting waiter per key, keys one at a time, so a crash
    belongs to the key that caused it. The leader's 0.35s origin delay gives the
    waiter several polls, so "before" lands before its first wake and "after"
    lands in a re-park, both well ahead of the fill.

    first_wake_on_grid holds the first park for a whole COLD_WAIT_POLL (the
    TEST_FAULTS switch in cold_wait()), for the arms that must abort before the
    first wake; left alone, the first wake comes after a few milliseconds.
    """
    return AbortSite(
        name="cwait",
        upstream=origin.port,
        directives="""cache_turbo_lock on;
            cache_turbo_lock_timeout 5s;""",
        anchor=lambda rig, uri: ColdWaitAnchor(rig, uri, "/_ab_status"),
        stored=lambda uri: True,
        forget=lambda uri: None,
        arrange=lambda rig: None,
        prime=False,
        origin_proxy=True,
        proxy_delay=0.35,
        server_extra="location = /_ab_status { cache_turbo_admin abort; }",
        main_extra=("env CT_TEST_COLD_FIRST_WAKE_ON_GRID=1;"
                    if first_wake_on_grid else ""),
        required_log=(r"TEST first cold wake held (?:100|[5-9]\d) ms"
                      if first_wake_on_grid else ""),
        origin_hits=1,
    )


def _cold_wait_l2_rig(ng: Nginx, origin: Origin, redis: RedisServer,
                      slug: str, keys: int, extra: str = "",
                      main_extra: str = "",
                      lock_timeout: str = "5s") -> AbortRig:
    """The cold-wait node with a shared Redis behind it, not yet entered."""
    site = _cold_wait_abort_site(origin)
    site = dataclasses.replace(site, directives=site.directives.replace(
        "lock_timeout 5s;", f"lock_timeout {lock_timeout};"))
    return AbortRig(ng, dataclasses.replace(
        site,
        directives=site.directives + f"""
            cache_turbo_redis 127.0.0.1:{redis.port} prefix=ctcw: timeout=2s;
            {extra}""",
        main_extra=main_extra), slug, keys)


def _cold_wait_prime_l2(rig: AbortRig, redis: RedisServer,
                        delay: float) -> dict[str, bytes]:
    """Fill every key, take its object and lock out of L2 again, empty L1 and
    slow the origin down. Returns the L2 objects: writing one back is what a
    peer's fill looks like to this node."""
    rig.proxy.delay = 0.0
    rig._prime()
    blobs = {}
    for uri in rig.uris:
        key = l2_key(uri, "ctcw:")
        assert wait_for(lambda key=key: redis.cli("EXISTS", key) == "1"), \
            f"{uri}: never reached L2"
        blob = redis.get_raw(key)
        assert blob is not None
        blobs[uri] = blob
        redis.cli("DEL", key, lock_key(uri, "ctcw:"))
    rig.node.restart()
    rig.proxy.delay = delay * sanitizer_time_scale()
    return blobs


def _cold_wait_late_timer_leg(ng: Nginx, origin: Origin,
                              redis: RedisServer) -> None:
    """CT1213-P1: a waiter whose timers always fire late still asks L2 about
    every 100 ms. timer_resolution 105ms moves the worker's clock in steps that
    pass an L2 grid point each time, so nearly every wake was armed as a look at
    L1 alone. The peer's object is put into L2 once the waiter is parked and the
    local leader needs 0.8s, so only an L2 re-poll can answer before it.

    Negative control (scratch src edit): drop the next_l2 check in
    cold_wait_timeout() and the waiter is answered by the leader's fill."""
    with _cold_wait_l2_rig(ng, origin, redis, "late", 1,
                           "cache_turbo_auto_vary off;",
                           "timer_resolution 105ms;") as rig:
        blobs = _cold_wait_prime_l2(rig, redis, 0.8)
        for uri in rig.uris:
            anchor = ColdWaitAnchor(rig, uri, "/_ab_status")
            waiter = Http1Client(rig.node.port, uri)
            parked_at = anchor.wait_parked()
            redis.set_raw(l2_key(uri, "ctcw:"), blobs[uri], 60_000)
            status, headers, body = waiter.read_response()
            answered = time.monotonic()
            filled_at = anchor.wait_final_reply()
            anchor.settle()
            assert status == 200 and headers.get("x-cache") == "HIT", (
                f"{uri}: {status} X-Cache={headers.get('x-cache')}")
            assert answered < filled_at, (
                f"{uri}: the waiter was answered {answered - parked_at:.3f}s "
                f"after its park, not before the leader's fill at "
                f"{filled_at - parked_at:.3f}s: its late wakes skipped L2")
            assert body == rig.bodies[uri], f"{uri}: not the peer's object"
            redis.cli("DEL", l2_key(uri, "ctcw:"), lock_key(uri, "ctcw:"))
        rig.node.stop()
        rig.node.assert_clean_logs()


# Keys a leg may use before it gives up on reaching the case it is about.
COLD_WAIT_MAX_KEYS = 8

# nginx may arm the grid from a clock that lags the test's by one tick of the
# coarse monotonic clock (10 ms at HZ=100) and by the millisecond it cuts off.
COLD_WAIT_CLOCK_LAG = 0.012


class _ColdWaitTally:
    """Counts the keys of a cold-wait leg that really took the path under test.

    A run that is slow at the wrong moment gets the same reply from the next
    ordinary L2 re-poll. Such a key still has to pass the leg's checks, but it
    proves nothing about the path and is not counted. keys() hands out the
    planned keys, then more until one counts, and fails when none of them did.
    """

    def __init__(self, planned: int) -> None:
        self.planned = planned
        self.verified = 0
        self.missed: list[str] = []

    def keys(self, keys: list[str]) -> Iterator[str]:
        for tried, key in enumerate(keys):
            if tried >= self.planned and self.verified:
                return
            yield key
        assert self.verified, (
            f"none of {len(keys)} keys took the path under test, so this run "
            f"proves nothing about it: {'; '.join(self.missed)}")

    def count(self, key: str, ok: bool, why: str) -> None:
        if ok:
            self.verified += 1
        else:
            self.missed.append(f"{key}: {why}")


@contextlib.contextmanager
def _redis_monitor(
        redis: RedisServer) -> Iterator[Callable[[], list[tuple[float, str]]]]:
    """MONITOR the server for the block. Calling the result returns every GET
    the server ran since then, in order, as (epoch seconds, key)."""
    with socket.create_connection(("127.0.0.1", redis.port), 10) as mon:
        mon.sendall(b"*1\r\n$7\r\nMONITOR\r\n")
        assert mon.recv(5, socket.MSG_WAITALL) == b"+OK\r\n"
        data = bytearray()

        def gets() -> list[tuple[float, str]]:
            end = uuid.uuid4().hex
            redis.cli("ECHO", end)
            while end.encode() not in data:
                chunk = mon.recv(65536)
                assert chunk, "Redis closed the MONITOR connection"
                data.extend(chunk)
            return [(float(m[1]), m[2].decode()) for m in re.finditer(
                rb'\+([0-9.]+) \[[^\]]*\] "GET" "([^"]*)"', data)]

        yield gets


def _cold_waits(rig: AbortRig) -> int:
    """The zone's count of requests that parked, read through the one worker."""
    return int(json.loads(
        fetch(rig.node.port, "/_ab_status")[1])["lock_waits"])


def _parked_before(rig: AbortRig, waits: int, deadline: float) -> bool:
    """Whether a request was seen parked, beyond the first `waits`, before the
    deadline (time.monotonic()). One that is still in its first pass when the
    fill lands or the lease ends is no waiter yet and may go to the origin."""
    while time.monotonic() < deadline:
        if _cold_waits(rig) > waits:
            return time.monotonic() < deadline
        time.sleep(0.002)
    return False


def _ahead_of_grid(sent: float, gets: list[tuple[float, str]],
                   objects: set[str]) -> int:
    """Index in gets of the waiter's first object GET that its L2 grid cannot
    have sent, or -1. gets starts with the waiter's first GET.

    The grid starts at the park, so not before `sent`, and each of its points
    sends at most one GET, a late one included. The first GET is the pass that
    parks. Number n (from 0) therefore leaves on grid point n or a later one if
    it is a grid GET, which is n * COLD_WAIT_POLL after `sent` at the earliest.
    An earlier one was sent between grid points. A slow host only makes GETs
    later, so it can hide such a GET but never fake one."""
    n = 0
    for i, (at, key) in enumerate(gets):
        if key not in objects:
            continue
        if at < sent + n * COLD_WAIT_POLL - COLD_WAIT_CLOCK_LAG:
            return i
        n += 1
    return -1


def _judge_off_grid(tally: _ColdWaitTally, key: str, sent: float,
                    gets: list[tuple[float, str]], objects: set[str],
                    answer: str) -> None:
    """Count the key if the last GET, for `answer`, is the one that was sent
    between two grid points: then no ordinary re-poll fetched the reply."""
    gets = [g for g in gets if g[0] >= sent]
    ahead = _ahead_of_grid(sent, gets, objects)
    tally.count(key, ahead >= 0 and ahead == len(gets) - 1
                and gets[ahead][1] == answer,
                "no answering GET provably between grid points, GETs at "
                + ", ".join(f"{(at - sent) * 1000:.0f}" for at, _ in gets)
                + " ms")


def _cold_wait_takeover_leg(ng: Nginx, origin: Origin, redis: RedisServer,
                            kept_node: bool = False) -> None:
    """CT1213-P1: a waiter that is about to take over a dead leader's fill asks
    L2 first. After the waiter's 100 ms L2 re-poll came back empty, a peer's
    object lands in L2 and the leader is reset, so the next look at L1 (about
    150 ms) finds the claim gone. The object must be served, not fetched again.
    The lock key is deleted because the dead leader's NX lock would otherwise
    keep the waiter from the origin and hide the case.

    Without kept_node the dead leader's stub is freed, so the waiter finds no
    node. With it, min_uses 2 keeps the node (it carries the count) with no
    lease on it: one throwaway request per key counts first, so the leader is
    the second.

    A key counts only if its last GET left ahead of the 200 ms re-poll
    (_judge_off_grid).

    Negative control (scratch src edit): drop the refreshing/refresh_lock_until
    half of the re-ask condition in access_l1(). For kept_node, making that half
    ask only about a lease still marked refreshing is enough. Dropping
    !ctn->refreshing alone changes nothing: every release also zeroes
    refresh_lock_until, so the expiry test is already true."""
    extra = "cache_turbo_auto_vary off;"
    if kept_node:
        extra += " cache_turbo_min_uses 2;"
    tally = _ColdWaitTally(3)
    with _cold_wait_l2_rig(ng, origin, redis,
                           "keptnode" if kept_node else "takeover",
                           COLD_WAIT_MAX_KEYS, extra) as rig:
        if kept_node:
            rig.proxy.delay = 0.0
            for uri in rig.uris:
                assert fetch(rig.node.port, uri)[0] == 200
        blobs = _cold_wait_prime_l2(rig, redis, 2.0)
        for uri in tally.keys(rig.uris):
            path = uri.removeprefix("/ab/")
            marker = f"GET /{path} ".encode()
            if kept_node:
                delay, rig.proxy.delay = rig.proxy.delay, 0.0
                assert fetch(rig.node.port, uri)[0] == 200
                rig.proxy.delay = delay
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            waits = _cold_waits(rig)
            leader = Http1Client(rig.node.port, uri)
            rig.proxy.wait_seen(marker)
            with _redis_monitor(redis) as monitored:
                sent = time.time()
                waiter = Http1Client(rig.node.port, uri)
                assert wait_for(lambda waits=waits: _cold_waits(rig) > waits,
                                interval=0.002), \
                    f"{uri}: the waiter never parked"
                due = time.monotonic() + 0.115
                redis.cli("DEL", lock_key(uri, "ctcw:"))
                time.sleep(max(0.0, due - time.monotonic()))
                redis.set_raw(l2_key(uri, "ctcw:"), blobs[uri], 60_000)
                leader.abort_rst()
                status, headers, body = waiter.read_response()
                gets = monitored()
            fetched = origin.hits_for(path) - base
            assert fetched == 1, (
                f"{uri}: {fetched} origin fetches, wanted the leader's alone: "
                f"the waiter took over without asking L2 again")
            assert status == 200 and headers.get("x-cache") == "HIT", (
                f"{uri}: {status} X-Cache={headers.get('x-cache')}")
            assert body == rig.bodies[uri], f"{uri}: not the peer's object"
            _judge_off_grid(tally, uri, sent, gets, {l2_key(uri, "ctcw:")},
                            l2_key(uri, "ctcw:"))
            redis.cli("DEL", l2_key(uri, "ctcw:"), lock_key(uri, "ctcw:"))
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_lease_leg(ng: Nginx, origin: Origin,
                         redis: RedisServer) -> None:
    """CT1213-P1: the local leader outlives its cache_turbo_lock_ttl lease, so
    a waiter is about to take the fill over from a stub still marked
    refreshing; it asks L2 first. The lease is counted in whole seconds: the
    waiter is sent 425 ms before the second turns, which puts an L2 grid point
    25 ms before the turn and a local look 25 ms after it. The peer's object is
    published between that grid point and the turn. The NX lock key is deleted
    so that it cannot keep a mistaken waiter from the origin.

    A key is not judged unless, between the publish and the turn, the worker
    answered a status request that shows the waiter parked. By then it has also
    handled every L2 reply older than the publish; a miss it handles only after
    the turn rightly goes to the origin. A judged key counts only if its last
    GET left ahead of the grid point 75 ms after the turn (_judge_off_grid).

    Negative control (scratch src edit): drop the refresh_lock_until test from
    the re-ask condition in access_l1() and the waiter goes to the origin."""
    tally = _ColdWaitTally(4)
    with _cold_wait_l2_rig(ng, origin, redis, "lease", COLD_WAIT_MAX_KEYS,
                           "cache_turbo_auto_vary off; "
                           "cache_turbo_lock_ttl 1s;") as rig:
        blobs = _cold_wait_prime_l2(rig, redis, 2.5)
        for uri in tally.keys(rig.uris):
            path = uri.removeprefix("/ab/")
            marker = f"GET /{path} ".encode()
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            waits = _cold_waits(rig)
            time.sleep((1.15 - time.time() % 1.0) % 1.0)
            turn = int(time.time()) + 1
            leader = Http1Client(rig.node.port, uri)
            rig.proxy.wait_seen(marker)
            time.sleep(max(0.0, turn - 0.425 - time.time()))
            with _redis_monitor(redis) as monitored:
                sent = time.time()
                waiter = Http1Client(rig.node.port, uri)
                time.sleep(max(0.0, turn - 0.2 - time.time()))
                redis.cli("DEL", lock_key(uri, "ctcw:"))
                time.sleep(max(0.0, turn - 0.015 - time.time()))
                redis.set_raw(l2_key(uri, "ctcw:"), blobs[uri], 60_000)
                in_time = _cold_waits(rig) > waits and time.time() < turn
                status, headers, body = waiter.read_response()
                answered = time.monotonic()
                filled_at = rig.proxy.wait_replied(marker)
                assert leader.read_response()[0] == 200
                gets = monitored()
            if in_time:
                fetched = origin.hits_for(path) - base
                assert fetched == 1, (
                    f"{uri}: {fetched} origin fetches, wanted the leader's "
                    f"alone: the waiter took over an expired lease without "
                    f"asking L2 again")
                assert status == 200 and headers.get("x-cache") == "HIT", (
                    f"{uri}: {status} X-Cache={headers.get('x-cache')}")
                assert answered < filled_at, (
                    f"{uri}: answered {answered - filled_at:.3f}s after the "
                    f"leader's fill, not from the peer's object")
                assert body == rig.bodies[uri], f"{uri}: not the peer's object"
                _judge_off_grid(tally, uri, sent, gets,
                                {l2_key(uri, "ctcw:")}, l2_key(uri, "ctcw:"))
            else:
                tally.count(uri, False, "not parked and published before the lease ran out")
            redis.cli("DEL", l2_key(uri, "ctcw:"), lock_key(uri, "ctcw:"))
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_prime_variant_only(
        rig: AbortRig, redis: RedisServer,
        headers: dict[str, str]) -> dict[str, tuple[str, bytes]]:
    """Fill one auto-Vary variant of every URL, then take everything but the
    variant objects out of L2 and restart the node: L2 holds the variant, no
    node knows the marker. Returns {origin path: (L2 key, variant body)}."""
    rig.proxy.delay = 0.0
    paths = [uri.removeprefix("/ab/") + "?v=or" for uri in rig.uris]
    primed = {}
    for path in paths:
        status, _, body = Http1Client(
            rig.node.port, f"/ab/{path}", headers=headers).read_response()
        assert status == 200, f"{path}: prime status {status}"
        primed[path] = body

    def objects() -> dict[str, str]:
        found = {}
        for key in redis.cli("KEYS", "ctcw:*").split():
            if redis.cli("TYPE", key) != "string":
                continue
            blob = redis.get_raw(key) or b""
            found.update({path: key for path, body in primed.items()
                          if body in blob})
        return found

    assert wait_for(lambda: len(objects()) == len(paths)), \
        f"L2 holds {objects()}, wanted one variant per URL"
    rig.node.stop()
    keep = objects()
    for key in redis.cli("KEYS", "ctcw:*").split():
        if key not in keep.values():
            redis.cli("DEL", key)
    rig.node.start()
    return {path: (keep[path], body) for path, body in primed.items()}


def _cold_wait_variant_switch_leg(ng: Nginx, origin: Origin,
                                  redis: RedisServer) -> None:
    """CT1213-P1: a marker that lands mid-wait moves the waiter to another key,
    and its last L2 answer was for the old one.

    L2 holds the waiter's variant but not the marker, as after the marker's
    eviction. A slow leader for another variant holds the claim on the base key,
    so the waiter parks there. The leader's fill lands about 25 ms past an L2
    grid point, so the next wake (50 ms past it) looks at L1 alone, finds the
    new marker and switches keys. It must ask L2 for that key, not the origin.
    A key is not judged unless the waiter parked before the fill, and counts
    only if that GET left ahead of the next grid point (_judge_off_grid).

    Negative control (scratch src edit): drop the whole re-ask condition in
    access_l1(). Dropping only its asked_key half is not enough, because the
    new key has no stub and the takeover half then asks."""
    lead = {"Origin": "https://lead.example"}
    wait = {"Origin": "https://wait.example"}
    scale = sanitizer_time_scale()
    hold, past_grid = 0.6 * scale, 0.225
    tally = _ColdWaitTally(3)
    with _cold_wait_l2_rig(ng, origin, redis, "vary",
                           COLD_WAIT_MAX_KEYS) as rig:
        primed = _cold_wait_prime_variant_only(rig, redis, wait)
        rig.proxy.delay = hold
        for path in tally.keys(list(primed)):
            variant, body_g = primed[path]
            marker = f"GET /{path} ".encode()
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            waits = _cold_waits(rig)
            leader = Http1Client(rig.node.port, f"/ab/{path}", headers=lead)
            fill_at = rig.proxy.wait_replied(marker)
            time.sleep(max(0.0, fill_at - past_grid - time.monotonic()))
            with _redis_monitor(redis) as monitored:
                sent = time.time()
                waiter = Http1Client(
                    rig.node.port, f"/ab/{path}", headers=wait)
                parked = _parked_before(rig, waits, fill_at)
                status, headers, body = waiter.read_response()
                gets = monitored()
            assert leader.read_response()[0] == 200
            if not parked:
                tally.count(path, False, "not parked before the fill")
                continue
            fetched = origin.hits_for(path) - base
            assert fetched == 1, (
                f"{path}: {fetched} origin fetches, wanted the leader's alone: "
                f"the waiter did not ask L2 for its own variant")
            assert status == 200 and headers.get("x-cache") == "HIT", (
                f"{path}: {status} X-Cache={headers.get('x-cache')}")
            assert body == body_g, f"{path}: not the waiter's variant"
            uri = f"/ab/{path.partition('?')[0]}"
            _judge_off_grid(tally, path, sent, gets,
                            {l2_key(uri, "ctcw:"), variant}, variant)
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_deadline_leg(ng: Nginx, origin: Origin,
                            redis: RedisServer) -> None:
    """CT1213-P1: the wake on the lock_timeout deadline asks L2 once more, even
    when timer_resolution 90ms makes it fire well past a 60 ms deadline and
    before the first 100 ms grid point. The leader's GET and the waiter's two
    (first pass, deadline) are counted on the server.

    Negative control (scratch src edit): drop the `remaining` cap on to_l2 in
    cold_wait() and the waiter asks only once."""
    with _cold_wait_l2_rig(
            ng, origin, redis, "deadline", 3,
            "cache_turbo_auto_vary off;", "timer_resolution 90ms;",
            "60ms") as rig:
        rig.proxy.delay = 0.8 * sanitizer_time_scale()
        for uri in rig.uris:
            path = uri.removeprefix("/ab/")
            marker = f"GET /{path} ".encode()
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            gets = int(_redis_get_calls(redis))
            leader = Http1Client(rig.node.port, uri)
            rig.proxy.wait_seen(marker)
            waiter = Http1Client(rig.node.port, uri)
            assert waiter.read_response()[0] == 200
            assert leader.read_response()[0] == 200
            gets = int(_redis_get_calls(redis)) - gets
            assert origin.hits_for(path) - base == 2, \
                f"{uri}: the waiter did not give up to the origin"
            assert gets == 3, (
                f"{uri}: {gets} GETs, wanted 3: the leader's, the waiter's "
                f"first and one at its deadline")
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_stale_answer_leg(ng: Nginx, origin: Origin,
                                redis: RedisServer) -> None:
    """CT1213-P1: a marker lands while the waiter's GET for the base key is
    still unanswered. The reply resumes it on its variant key holding the base
    key's miss; it must ask L2 again rather than claim the fill itself. Redis
    is paused from before an L2 grid point of the waiter until after the
    leader's fill, so its GET spans the fill. The takeover half of the re-ask
    in access_l1() cannot help: this pass already carries its own L2 answer.

    A key is not judged unless the waiter parked before the fill, and Redis is
    paused only after that. It counts only if the server ran the waiter's
    base-key GET after the leader's reply was complete, and then its variant
    GET. The one worker had stored the marker by then and sends no base-key GET
    once it has, so the miss came back to a waiter that had already changed
    keys. A re-poll on the grid cannot give that order: it would ask for the
    variant in the first place.

    Negative control (scratch src edit): drop the asked_key half of the re-ask
    condition in access_l1() and the waiter goes to the origin."""
    lead = {"Origin": "https://lead.example"}
    wait = {"Origin": "https://wait.example"}
    scale = sanitizer_time_scale()
    tally = _ColdWaitTally(2)
    with _cold_wait_l2_rig(ng, origin, redis, "inflight",
                           COLD_WAIT_MAX_KEYS) as rig:
        primed = _cold_wait_prime_variant_only(rig, redis, wait)
        rig.proxy.delay = 0.8 * scale
        for path in tally.keys(list(primed)):
            variant, body_g = primed[path]
            marker = f"GET /{path} ".encode()
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            waits = _cold_waits(rig)
            leader = Http1Client(rig.node.port, f"/ab/{path}", headers=lead)
            fill_at = rig.proxy.wait_replied(marker)
            time.sleep(max(0.0, fill_at - 0.45 * scale - time.monotonic()))
            with _redis_monitor(redis) as monitored:
                waiter = Http1Client(
                    rig.node.port, f"/ab/{path}", headers=wait)
                parked = _parked_before(rig, waits, fill_at)
                time.sleep(max(0.0, fill_at - 0.25 * scale - time.monotonic()))
                redis.cli("CLIENT", "PAUSE", str(int(500 * scale)), "ALL")
                assert leader.read_response()[0] == 200
                led = time.time()
                status, headers, body = waiter.read_response()
                gets = monitored()
            if not parked:
                tally.count(path, False, "not parked before the fill")
                continue
            fetched = origin.hits_for(path) - base
            assert fetched == 1, (
                f"{path}: {fetched} origin fetches, wanted the leader's alone: "
                f"the waiter used the base key's L2 answer for its variant")
            assert status == 200 and headers.get("x-cache") == "HIT", (
                f"{path}: {status} X-Cache={headers.get('x-cache')}")
            assert body == body_g, f"{path}: not the waiter's variant"
            base_key = l2_key(f"/ab/{path.partition('?')[0]}", "ctcw:")
            tally.count(
                path, [k for at, k in gets if at > led] == [base_key, variant],
                "no base-key GET was open across the leader's fill")
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_revalidate_leg(ng: Nginx, origin: Origin,
                              redis: RedisServer) -> None:
    """CT1213-P1: a marker revalidation launched by a waiting request is
    followed at once by the object GET, also when it left on a wake that was to
    look at L1 alone. L2 holds the marker but no object; the waiter parks on its
    variant key behind a slow leader, with a 1 s revalidation window. The
    window counts whole seconds and a request revalidates once, so the waiter
    is sent 125 ms before the second turns: the first wake to see the marker
    aged is the local one, 150 ms after the park. MONITOR gives the order and
    timing of the GETs. A key counts only if the object GET right behind the
    revalidation left ahead of the next grid point (_ahead_of_grid), where a
    grid wake would have sent it anyway.

    Negative control (scratch src edit): drop the l2_neg_force assignment at
    the end of access_l2_marker_consume() and a revalidation launched on a
    local wake is followed by the object GET only on the next grid point, so
    no key counts."""
    wait = {"Origin": "https://wait.example"}
    scale = sanitizer_time_scale()
    tally = _ColdWaitTally(3)
    with _cold_wait_l2_rig(
            ng, origin, redis, "reval", COLD_WAIT_MAX_KEYS,
            "cache_turbo_vary_marker_revalidate 1;",
            lock_timeout="30s") as rig:
        rig.proxy.delay = 0.0
        keys = {}
        for uri in rig.uris:
            path = uri.removeprefix("/ab/") + "?v=or"
            redis.cli("FLUSHDB")
            status, _, body = Http1Client(
                rig.node.port, f"/ab/{path}", headers=wait).read_response()
            assert status == 200, f"{path}: prime status {status}"

            def split(body: bytes = body) -> tuple[list[str], list[str]]:
                objects, others = [], []
                for key in redis.cli("KEYS", "ctcw:*").split():
                    if (redis.cli("TYPE", key) != "string"
                            or key.startswith("ctcw:lock:")):
                        continue
                    blob = redis.get_raw(key) or b""
                    (objects if body in blob else others).append(key)
                return objects, others

            assert wait_for(lambda: [len(k) for k in split()] == [1, 1]), \
                f"{path}: L2 holds {split()}, wanted the object and its marker"
            (obj,), (mark,) = split()
            keys[path] = (obj, mark, redis.get_raw(mark))
        redis.cli("FLUSHDB")
        rig.node.restart()
        rig.proxy.delay = 1.8 * scale
        for path in tally.keys(list(keys)):
            obj, mark, blob = keys[path]
            assert blob is not None
            redis.set_raw(mark, blob, 60_000)
            marker = f"GET /{path} ".encode()
            base = origin.hits_for(path)
            rig.proxy.watch([marker])
            with _redis_monitor(redis) as monitored:
                # The leader stamps the L1 marker early in a second.
                time.sleep((1.15 - time.time() % 1.0) % 1.0)
                turn = int(time.time()) + 1
                leader = Http1Client(
                    rig.node.port, f"/ab/{path}", headers=wait)
                rig.proxy.wait_seen(marker)
                time.sleep(max(0.0, turn - 0.125 - time.time()))
                sent = time.time()
                status, headers, _ = Http1Client(
                    rig.node.port, f"/ab/{path}",
                    headers=wait).read_response()
                assert leader.read_response()[0] == 200
                gets = [g for g in monitored() if g[0] >= sent]
            assert origin.hits_for(path) - base == 1, \
                f"{path}: the waiter went to the origin"
            assert status == 200 and headers.get("x-cache") == "HIT", (
                f"{path}: {status} X-Cache={headers.get('x-cache')}")
            ahead = _ahead_of_grid(sent, gets, {obj})
            tally.count(path, ahead > 1 and gets[ahead - 1][1] == mark,
                        "no object GET right behind a revalidation between "
                        "grid points, GETs at " + ", ".join(
                            f"{(at - sent) * 1000:.0f}"
                            f"{'m' if k == mark else ''}" for at, k in gets)
                        + " ms (m: marker)")
        rig.node.stop()
        rig.node.assert_clean_logs()


def _cold_wait_launch_fail_leg(ng: Nginx, origin: Origin,
                               debug: bool) -> None:
    """A cold waiter whose L2 GET cannot launch. The peer is the broadcast
    address of /l2launchfail/ (connect() fails at once, no op is in flight),
    so l2_done stays clear. The waiter's first pass tries one GET; after that
    only the wakes on the 100 ms L2 grid may try again, never the local looks
    at L1 between them.

    Each launch attempt logs one "connect() to <peer> failed" line. The
    lines carry no connection number, so the leader's are taken out by count:
    its GET and lock attempt happen before the waiter is sent, and its one
    write-through SET with the fill.

    Negative control (scratch src edit, turns this leg red): drop the
    `!ctx->waiting || ctx->l2_neg_force` condition in access_l2_get()."""
    peer = f"127.255.255.255:{ng.port + PORT_OFFSETS['l2_launch_fail_peer']}"
    base_site = _cold_wait_abort_site(origin)
    site = dataclasses.replace(
        base_site,
        directives=base_site.directives + f"""
            cache_turbo_auto_vary off;
            cache_turbo_redis {peer} prefix=ctcw: timeout=250ms connect_backoff=0;""")
    with AbortRig(ng, site, "nolaunch", 1, "debug" if debug else None) as rig:
        uri = rig.uris[0]
        base = origin.hits_for(f"{site.name}-")
        anchor = rig.anchor(uri)
        failed = f"connect() to {peer} failed"
        leader_before = rig.node.diagnostics().count(failed)
        assert leader_before == 2, (
            f"{uri}: {leader_before} launch failures from the leader ahead of "
            f"the waiter, wanted its GET and its lock")
        sent = time.monotonic()
        waiter = Http1Client(rig.node.port, uri)
        parked_at = anchor.wait_parked()
        status, headers, body = waiter.read_response()
        elapsed = time.monotonic() - sent
        anchor.settle()
        assert status == 200, f"{uri}: status {status}"
        assert headers.get("x-cache") == site.served, (
            f"{uri}: X-Cache={headers.get('x-cache')}, wanted {site.served}")
        assert body == rig.bodies[uri], f"{uri}: body {body!r} is not the fill"
        anchor.assert_each_step_once()
        rig.assert_no_origin_traffic(origin, base)

        log = rig.node.diagnostics()
        # Less the leader's SET, and the waiter's first pass.
        retries = log.count(failed) - leader_before - 1 - 1
        parked = anchor.times().final_reply_at - parked_at
        # One grid point may slip on a late timer.
        floor = max(2, int(parked / COLD_WAIT_POLL) - 1)
        ceiling = int(elapsed / COLD_WAIT_POLL)
        assert floor <= retries <= ceiling, (
            f"{uri}: {retries} GET retries in a {elapsed:.3f}s request, wanted "
            f"{floor} to {ceiling}, one per {COLD_WAIT_POLL}s")
        if debug:
            wakes = log.count(f'cold-miss wait wake "{uri}"')
            assert wakes >= retries + 3, (
                f"{uri}: {wakes} wakes for {retries} retries, so no local "
                f"wake was there to leave the launch alone")
        rig.node.stop()
        rig.node.assert_clean_logs()


def test_l2_abort_cold_wait_parks(ng: Nginx, origin: Origin) -> None:
    """The cold-wait anchor's own proof: the waiter parks on the timer, re-polls
    several times, is served the leader's fill from L1, and an L1 hit
    afterwards neither waits nor reaches the origin. A second
    node then repeats the wait with an L2 whose GET cannot launch."""
    debug = binary_has_debug_log(str(ng.binary))
    site = _cold_wait_abort_site(origin)
    with AbortRig(ng, site, "parks", 1, "debug" if debug else None) as rig:
        uri = rig.uris[0]
        base = origin.hits_for(f"{site.name}-")
        anchor = rig.anchor(uri)
        waiter = Http1Client(rig.node.port, uri)
        parked_at = anchor.wait_parked()
        status, headers, body = waiter.read_response()
        answered = time.monotonic()
        anchor.settle()
        assert status == 200, f"{uri}: status {status}"
        assert headers.get("x-cache") == site.served, (
            f"{uri}: X-Cache={headers.get('x-cache')}, wanted {site.served}")
        assert body == rig.bodies[uri], f"{uri}: body {body!r} is not the fill"
        anchor.assert_each_step_once()
        t = anchor.times()
        assert parked_at < t.final_reply_at <= answered, (
            f"{uri}: the waiter was answered before the fill: {t}")
        assert t.final_reply_at - t.parked_at > 2 * COLD_WAIT_POLL, (
            f"{uri}: the fill landed {t.final_reply_at - t.parked_at:.3f}s after "
            f"the park, too soon for a re-park, so the after arm tests nothing")
        if debug:
            log = rig.node.diagnostics()
            waits = log.count(f'cold-miss WAIT "{uri}"')
            wakes = log.count(f'cold-miss wait wake "{uri}"')
            assert waits >= 2 and wakes == waits, (
                f"{uri}: {waits} parks and {wakes} wakes, wanted several, "
                f"each woken once")
            # CT1213-P1: the first look at L1 comes well before the 100 ms L2
            # re-poll period. Read from the armed delay, not from a clock.
            armed = re.search(
                'cold-miss WAIT "' + re.escape(uri) + r'" poll=(\d+) ms', log)
            assert armed, f"{uri}: no armed cold wait in the log"
            first = int(armed[1])
            assert first <= 20, (
                f"{uri}: the first wake was armed {first} ms out, so a short "
                f"fill would be served late")

        # Negative control: L1 now answers alone.
        waits_before = anchor.lock_waits()
        started = time.monotonic()
        status, headers, _ = Http1Client(rig.node.port, uri).read_response()
        elapsed = time.monotonic() - started
        assert status == 200 and headers.get("x-cache") == site.served, (
            f"{uri}: L1 answer {status} X-Cache={headers.get('x-cache')}")
        assert anchor.lock_waits() == waits_before, f"{uri}: an L1 hit waited"
        assert elapsed < COLD_WAIT_POLL, (
            f"{uri}: an L1 hit took {elapsed:.3f}s, as long as a poll")
        rig.assert_no_origin_traffic(origin, base)
        rig.node.stop()
        rig.node.assert_clean_logs()
    _cold_wait_launch_fail_leg(ng, origin, debug)


def test_l2_stale_park_resume_cold_wait(ng: Nginx, origin: Origin) -> None:
    """BP-B2: a cold-wait poll timer stamped one generation behind the live
    park is dropped by the park-generation check (TEST_FAULTS tripwire).

    X-CT-Test-Stale-Park makes the waiter's first park in cold_wait() fire a
    decoy poll timer, stamped one generation behind, through
    cold_wait_timeout(). Only the first park injects, so however many polls
    the wait takes there is exactly one "stale park resume cold_wait" alert.
    The live timer still resumes the waiter, which is served the leader's
    fill. A second key's waiter, without the header, waits, is served and
    logs nothing new."""
    site = _cold_wait_abort_site(origin)
    with AbortRig(ng, site, "stale", 2) as rig:
        uri, clean_uri = rig.uris
        assert not rig.node.fatal_lines(), (
            f"alerts before the injection: {rig.node.fatal_lines()}")
        anchor = rig.anchor(uri)
        client = Http1Client(rig.node.port, uri,
                             headers={"X-CT-Test-Stale-Park": "1"})
        anchor.wait_parked()
        status, headers, body = client.read_response()
        anchor.settle()
        assert status == 200, f"{uri}: status {status}"
        assert headers.get("x-cache") == site.served, (
            f"{uri}: X-Cache={headers.get('x-cache')}, wanted {site.served}")
        assert body == rig.bodies[uri], f"{uri}: body {body!r} is not the fill"
        anchor.assert_each_step_once()

        fatal = rig.node.fatal_lines()
        needle = "stale park resume cold_wait"
        assert len(fatal) == 1 and needle in fatal[0], (
            f"wanted exactly one {needle!r} alert (first park only), "
            f"got {fatal}")

        clean = rig.anchor(clean_uri)
        waiter = Http1Client(rig.node.port, clean_uri)
        clean.wait_parked()
        status, headers, body = waiter.read_response()
        clean.settle()
        assert status == 200 and headers.get("x-cache") == site.served, (
            f"{clean_uri}: {status} X-Cache={headers.get('x-cache')}")
        assert body == rig.bodies[clean_uri], f"{clean_uri}: wrong body"
        clean.assert_each_step_once()
        assert rig.node.fatal_lines() == fatal, (
            "new alerts on the clean request: "
            f"{rig.node.fatal_lines()[len(fatal):]}")


def test_l2_abort_cold_wait_before_first_wake(ng: Nginx, origin: Origin) -> None:
    """A waiter that aborts before its first wake holds only the park
    reference, so no re-poll can hide a double finalize. The before arm needs
    only most aborts in that window; this one needs every abort there."""
    site = _cold_wait_abort_site(origin, first_wake_on_grid=True)
    for kind in ("http1_rst", "h2_rst_stream"):
        result = run_abort_arm(ng, origin, site, kind, "before")
        assert_abort_clean(result)
        late = [round(x.minus_reply * 1000, 1)
                for x in result.landings if not x.in_phase]
        assert not late, (
            f"{result.arm}: aborts {late} ms from the fill missed the first "
            f"park")


def test_l2_abort_cold_wait_http1_rst_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin, True), "http1_rst",
                   "before")


def test_l2_abort_cold_wait_http1_rst_after(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "http1_rst", "after")


def test_l2_abort_cold_wait_http1_rst_boundary(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "http1_rst", "boundary")


def test_l2_abort_cold_wait_http1_fin_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin, True), "http1_fin",
                   "before")


def test_l2_abort_cold_wait_http1_fin_after(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "http1_fin", "after")


def test_l2_abort_cold_wait_http1_fin_boundary(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "http1_fin", "boundary")


def test_l2_abort_cold_wait_h2_rst_stream_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin, True), "h2_rst_stream",
                   "before")


def test_l2_abort_cold_wait_h2_rst_stream_after(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "h2_rst_stream", "after")


def test_l2_abort_cold_wait_h2_rst_stream_boundary(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "h2_rst_stream", "boundary")


def test_l2_abort_cold_wait_h2_close_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin, True), "h2_close",
                   "before")


def test_l2_abort_cold_wait_h2_close_after(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "h2_close", "after")


def test_l2_abort_cold_wait_h2_close_boundary(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _cold_wait_abort_site(origin), "h2_close", "boundary")


def test_l2_abort_cold_wait_clean_http1(ng: Nginx, origin: Origin) -> None:
    run_clean_test(ng, origin, _cold_wait_abort_site(origin), "http1")


def test_l2_abort_cold_wait_clean_http2(ng: Nginx, origin: Origin) -> None:
    run_clean_test(ng, origin, _cold_wait_abort_site(origin), "http2")



# Walk sites. Each has its own db and prefix: an all-purge deletes every key
# under its prefix in its db, and a tag purge reads one set there.
ABORT_SSCAN_DB = "9"
ABORT_SSCAN_PREFIX = "ctabtag:"
ABORT_SCAN_DB = "10"
ABORT_SCAN_PREFIX = "ctabscan:"
ABORT_KEY_DB = "11"
ABORT_KEY_PREFIX = "ctabkey:"
# Keys per walked tag or keyspace: one page, so a page purge that dropped none
# shows, and the walk's command count stays fixed.
ABORT_WALK_KEYS = 4


def _resp(*args: str) -> bytes:
    """A whole RESP command."""
    return b"*%d\r\n" % len(args) + _resp_args(*args)


def _resp_args(*args: str) -> bytes:
    """Leading arguments of a RESP command, without its array header: a marker
    for a command whose later arguments do not matter."""
    out = b""
    for a in args:
        raw = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(raw), raw)
    return out


def _abort_walk_keys(prefix: str, uri: str) -> list[str]:
    """Well-formed object keys, <prefix><64 hex>, distinct per uri: the shape a
    tag purge hex-decodes to reach L1 and the object's lock key."""
    seed = hashlib.sha256(uri.encode()).hexdigest()[:56]
    return [f"{prefix}{seed}{i:08x}" for i in range(ABORT_WALK_KEYS)]


def _walk_admin(path: str, db: str, prefix: str, timeout: str = "2s") -> str:
    return f"""location = {path} {{
            cache_turbo_admin abort;
            cache_turbo_redis 127.0.0.1:{{proxy_port}} db={db} prefix={prefix} timeout={timeout};
        }}"""


def _sscan_walk_abort_site(redis: RedisServer,
                           timeout: str = "2s") -> AbortSite:
    """SSCAN tag walk: POST ?tag= on an admin location. redis_sscan() takes
    r->main->count++ and walk_finish() resumes: it finalizes with the
    callback's result and only then runs the posted requests, the same order
    as the other sites. Unlike them it never re-runs the phase engine, and
    the callback itself does not finalize.

    Each request walks its own tag of ABORT_WALK_KEYS members, one page: SSCAN
    on one op connection, then the page's UNLINK on a second, which the walk
    waits for before it answers. The SREM of the page goes out on a third
    connection only after the answer. Every op connection opens with SELECT.
    """
    def db(*args: str) -> str:
        return redis.cli("-n", ABORT_SSCAN_DB, *args)

    def tag_key(uri: str) -> str:
        return f"{ABORT_SSCAN_PREFIX}tag:{_abort_tag(uri)}"

    def fill(rig: AbortRig) -> None:
        for uri in rig.uris:
            keys = _abort_walk_keys(ABORT_SSCAN_PREFIX, uri)
            for key in keys:
                db("SET", key, "v", "EX", "300")
            db("SADD", tag_key(uri), *keys)

    def anchor(rig: AbortRig, uri: str) -> WalkAnchor:
        return WalkAnchor(
            rig.proxy,
            [_resp("SELECT", ABORT_SSCAN_DB),
             _resp_args("SSCAN", tag_key(uri), "0"), b"$6\r\nUNLINK\r\n"],
            sends=[3, 1, 1, 1], trailing=[b"$4\r\nSREM\r\n"])

    def verify(rig: AbortRig, uri: str, status: int, body: bytes) -> None:
        assert status == 200, f"{uri}: status {status} {body!r}"
        assert json.loads(body) == {"purged": ABORT_WALK_KEYS}, (
            f"{uri}: purge answered {body!r}")
        left = [k for k in _abort_walk_keys(ABORT_SSCAN_PREFIX, uri)
                if db("EXISTS", k) != "0"]
        assert not left, f"{uri}: the tag purge left {left}"
        tkey = tag_key(uri)
        assert wait_for(lambda: db("EXISTS", tkey) == "0", timeout=10.0), \
            f"{uri}: the tag purge left {tkey} with members {db('SMEMBERS', tkey)}"

    return AbortSite(
        name="sscan",
        upstream=redis.port,
        directives="",
        anchor=anchor,
        stored=lambda uri: db("EXISTS", tag_key(uri)) == "1",
        forget=lambda uri: db("DEL", tag_key(uri),
                              *_abort_walk_keys(ABORT_SSCAN_PREFIX, uri)),
        arrange=fill,
        prime=False,
        method="POST",
        target=lambda uri: f"/_ab_sscan?tag={_abort_tag(uri)}",
        verify=verify,
        server_extra=_walk_admin("/_ab_sscan", ABORT_SSCAN_DB, ABORT_SSCAN_PREFIX,
                                 timeout),
    )


def _scan_walk_abort_site(redis: RedisServer,
                          timeout: str = "2s") -> AbortSite:
    """SCAN all-purge walk: POST ?all=1 on an admin location. redis_scan_del()
    takes r->main->count++ and walk_finish() resumes, as for SSCAN.

    An all-purge empties the whole prefix, so each request's keys are written
    when its anchor is built, not up front: a later request would otherwise walk
    an empty keyspace. One page: SCAN on one op connection, then the page's
    UNLINK on a second, which the walk waits for before it answers. Both
    connections open with SELECT.
    """
    def db(*args: str) -> str:
        return redis.cli("-n", ABORT_SCAN_DB, *args)

    def anchor(rig: AbortRig, uri: str) -> WalkAnchor:
        for key in _abort_walk_keys(ABORT_SCAN_PREFIX, uri):
            db("SET", key, "v", "EX", "300")
        return WalkAnchor(
            rig.proxy,
            [_resp("SELECT", ABORT_SCAN_DB),
             _resp_args("SCAN", "0", "MATCH", f"{ABORT_SCAN_PREFIX}*"),
             b"$6\r\nUNLINK\r\n"],
            sends=[2, 1, 1])

    def verify(rig: AbortRig, uri: str, status: int, body: bytes) -> None:
        assert status == 200, f"{uri}: status {status} {body!r}"
        reply = json.loads(body)
        assert reply.get("scan_pages") == 1 and "l2" not in reply, (
            f"{uri}: purge answered {body!r}")
        assert wait_for(lambda: db("DBSIZE") == "0"), (
            f"{uri}: the all-purge left {db('DBSIZE')} keys")

    return AbortSite(
        name="scan",
        upstream=redis.port,
        directives="",
        anchor=anchor,
        stored=lambda uri: True,
        forget=lambda uri: db("DEL", *_abort_walk_keys(ABORT_SCAN_PREFIX, uri)),
        arrange=lambda rig: None,
        prime=False,
        method="POST",
        target=lambda uri: "/_ab_scan?all=1",
        verify=verify,
        server_extra=_walk_admin("/_ab_scan", ABORT_SCAN_DB, ABORT_SCAN_PREFIX,
                                 timeout),
    )


def _admin_purge_key_abort_site(redis: RedisServer) -> AbortSite:
    """Admin ?key= purge: the request parks until Redis answers the delete.

    Each request purges its own key, written to L2 when its anchor is built.
    One op connection: SELECT, then DEL of the object key and of the lock key,
    then the answer.
    """
    def db(*args: str) -> str:
        return redis.cli("-n", ABORT_KEY_DB, *args)

    def anchor(rig: AbortRig, uri: str) -> WalkAnchor:
        db("SET", l2_key(uri, ABORT_KEY_PREFIX), "v", "EX", "300")
        return WalkAnchor(
            rig.proxy,
            [_resp("SELECT", ABORT_KEY_DB), b"$3\r\nDEL\r\n"], sends=[1, 2])

    def verify(rig: AbortRig, uri: str, status: int, body: bytes) -> None:
        assert status == 200 and json.loads(body) == {"purged": 0}, (
            f"{uri}: purge answered {status} {body!r}")
        assert db("EXISTS", l2_key(uri, ABORT_KEY_PREFIX)) == "0", (
            f"{uri}: the purge answered but the L2 key is still there")

    return AbortSite(
        name="pkey",
        upstream=redis.port,
        directives="",
        anchor=anchor,
        stored=lambda uri: True,
        forget=lambda uri: db("DEL", l2_key(uri, ABORT_KEY_PREFIX)),
        arrange=lambda rig: None,
        prime=False,
        method="POST",
        target=lambda uri: f"/_ab_key?key={uri}",
        verify=verify,
        server_extra=_walk_admin("/_ab_key", ABORT_KEY_DB, ABORT_KEY_PREFIX),
    )


def _abort_tag(uri: str) -> str:
    return uri.removeprefix("/ab/")


def _admin_warm_abort_site(ng: Nginx) -> AbortSite:
    """Control: the admin warm ?url_file= park, which already resumes in the
    fixed order (finalize, then run_posted_requests on a captured connection).
    Its task sleeps WARM_FILE_TEST_DELAY on a ".delay-fstat" list (TEST_FAULTS),
    so every key costs that long: the arms below are a subset, not the matrix.
    The list is empty, so the warm has nothing to fetch.
    """
    lists = ng.root.parent / "abort-warm-lists"

    def path(uri: str) -> pathlib.Path:
        return lists / f"{_abort_tag(uri)}.delay-fstat"

    def verify(rig: AbortRig, uri: str, status: int, body: bytes) -> None:
        assert status == 200 and json.loads(body) == {"warmed": 0}, (
            f"{uri}: warm answered {status} {body!r}")

    return AbortSite(
        name="warm",
        upstream=ng.origin_port,
        directives="",
        anchor=lambda rig, uri: FileAnchor(path(uri)),
        stored=lambda uri: True,
        forget=lambda uri: path(uri).unlink(missing_ok=True),
        arrange=lambda rig: lists.mkdir(parents=True, exist_ok=True),
        prime=False,
        method="POST",
        # HG-URLFILE-CONFINE: url_file is relative to cache_turbo_warm_dir.
        target=lambda uri: f"/_ab_warm?url_file={path(uri).name}",
        verify=verify,
        main_extra="thread_pool cache_turbo_warm threads=1 max_queue=64;",
        server_extra="""location = /_ab_warm {
            cache_turbo_admin abort;
            cache_turbo_warm_dir %s;
            aio threads=cache_turbo_warm;
        }""" % lists,
    )


def test_l2_abort_sscan_walk_http1_rst_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_rst", "before")


def test_l2_abort_sscan_walk_http1_rst_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_rst", "after")


def test_l2_abort_sscan_walk_http1_rst_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_rst", "boundary")


def test_l2_abort_sscan_walk_http1_fin_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_fin", "before")


def test_l2_abort_sscan_walk_http1_fin_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_fin", "after")


def test_l2_abort_sscan_walk_http1_fin_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "http1_fin", "boundary")


def test_l2_abort_sscan_walk_h2_rst_stream_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_rst_stream", "before")


def test_l2_abort_sscan_walk_h2_rst_stream_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_rst_stream", "after")


def test_l2_abort_sscan_walk_h2_rst_stream_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_rst_stream", "boundary")


def test_l2_abort_sscan_walk_h2_close_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_close", "before")


def test_l2_abort_sscan_walk_h2_close_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_close", "after")


def test_l2_abort_sscan_walk_h2_close_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _sscan_walk_abort_site(redis), "h2_close", "boundary")


def test_l2_abort_sscan_walk_clean_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _sscan_walk_abort_site(redis), "http1")


def test_l2_abort_sscan_walk_clean_http2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _sscan_walk_abort_site(redis), "http2")


def test_l2_abort_scan_walk_http1_rst_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_rst", "before")


def test_l2_abort_scan_walk_http1_rst_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_rst", "after")


def test_l2_abort_scan_walk_http1_rst_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_rst", "boundary")


def test_l2_abort_scan_walk_http1_fin_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_fin", "before")


def test_l2_abort_scan_walk_http1_fin_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_fin", "after")


def test_l2_abort_scan_walk_http1_fin_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "http1_fin", "boundary")


def test_l2_abort_scan_walk_h2_rst_stream_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_rst_stream", "before")


def test_l2_abort_scan_walk_h2_rst_stream_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_rst_stream", "after")


def test_l2_abort_scan_walk_h2_rst_stream_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_rst_stream", "boundary")


def test_l2_abort_scan_walk_h2_close_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_close", "before")


def test_l2_abort_scan_walk_h2_close_after(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_close", "after")


def test_l2_abort_scan_walk_h2_close_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _scan_walk_abort_site(redis), "h2_close", "boundary")


def test_l2_abort_scan_walk_clean_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _scan_walk_abort_site(redis), "http1")


def test_l2_abort_scan_walk_clean_http2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _scan_walk_abort_site(redis), "http2")


def test_l2_abort_admin_purge_key_http1_rst_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _admin_purge_key_abort_site(redis),
                   "http1_rst", "before")


def test_l2_abort_admin_purge_key_h2_close_boundary(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _admin_purge_key_abort_site(redis),
                   "h2_close", "boundary")


def test_l2_abort_admin_purge_key_clean_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_clean_test(ng, origin, _admin_purge_key_abort_site(redis), "http1")


def test_l2_abort_admin_purge_key_http1_fin_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _admin_purge_key_abort_site(redis),
                   "http1_fin", "before")


def test_l2_abort_admin_purge_key_h2_rst_stream_before(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_abort_test(ng, origin, _admin_purge_key_abort_site(redis),
                   "h2_rst_stream", "before")


def test_l2_abort_admin_warm_http1_rst_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _admin_warm_abort_site(ng), "http1_rst", "before")


def test_l2_abort_admin_warm_http1_fin_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _admin_warm_abort_site(ng), "http1_fin", "before")


def test_l2_abort_admin_warm_h2_rst_stream_before(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _admin_warm_abort_site(ng), "h2_rst_stream", "before")


def test_l2_abort_admin_warm_h2_close_boundary(ng: Nginx, origin: Origin) -> None:
    run_abort_test(ng, origin, _admin_warm_abort_site(ng), "h2_close", "boundary")


def test_l2_abort_admin_warm_clean_http1(ng: Nginx, origin: Origin) -> None:
    run_clean_test(ng, origin, _admin_warm_abort_site(ng), "http1")


# --------------------------------------------------------------------------- #
# Client events while parked (CT-PARKED-REENTRY). See abort_fixture's
# REENTRY_ARMS. HTTP/2 is out of scope by reading: a parked new stream has sent
# nothing, so it has no write event of its own to fire.
# --------------------------------------------------------------------------- #

def _purge_walk_reentry_site(redis: RedisServer) -> AbortSite:
    """PURGE on a cached location with Redis and auto Vary (on by default):
    purge_auto_vary() starts the variant-index walk, redis_sscan() takes
    r->main->count++, purge_request drops it again (purge.c, S231-VARY-LEAK) and
    returns NGX_DONE from the precontent phase, so the request stays there with
    the phase runner as its write handler. walk_finish() answers {"purged":N}.
    Nothing needs priming: the walk runs on an empty index too."""
    def verify(rig: AbortRig, uri: str, status: int, body: bytes) -> None:
        assert status == 200, f"{uri}: status {status} {body!r}"
        assert "purged" in json.loads(body), f"{uri}: purge answered {body!r}"

    return AbortSite(
        name="pwalk",
        upstream=redis.port,
        directives="""cache_turbo_redis 127.0.0.1:{proxy_port} prefix=ctp: timeout=2s;
            cache_turbo_purge on;""",
        anchor=lambda rig, uri: ProxyAnchor(rig.proxy, [b"$5\r\nSSCAN\r\n"]),
        stored=lambda uri: True,
        forget=lambda uri: None,
        arrange=lambda rig: None,
        prime=False,
        method="PURGE",
        verify=verify,
    )


def test_l2_reentry_redis_get_poke(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_get_abort_site(redis), "poke")


def test_l2_reentry_redis_get_rst(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_get_abort_site(redis), "rst")


def test_l2_reentry_redis_get_clean(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_get_abort_site(redis), "clean")


def test_l2_reentry_redis_get_control(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_get_abort_site(redis), "control")


def test_l2_reentry_memcached_get_poke(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_reentry_test(ng, origin, _memcached_get_abort_site(mc), "poke")


def test_l2_reentry_memcached_get_rst(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_reentry_test(ng, origin, _memcached_get_abort_site(mc), "rst")


def test_l2_reentry_memcached_get_clean(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_reentry_test(ng, origin, _memcached_get_abort_site(mc), "clean")


def test_l2_reentry_memcached_get_control(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_reentry_test(ng, origin, _memcached_get_abort_site(mc), "control")


def test_l2_reentry_redis_lock_poke(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_lock_abort_site(redis), "poke")


def test_l2_reentry_redis_lock_rst(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_lock_abort_site(redis), "rst")


def test_l2_reentry_redis_lock_clean(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_lock_abort_site(redis), "clean")


def test_l2_reentry_redis_lock_control(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _redis_lock_abort_site(redis), "control")


def test_l2_reentry_cold_wait_poke(
        ng: Nginx, origin: Origin) -> None:
    run_reentry_test(ng, origin, _cold_wait_abort_site(origin), "poke")


def test_l2_reentry_cold_wait_rst(
        ng: Nginx, origin: Origin) -> None:
    run_reentry_test(ng, origin, _cold_wait_abort_site(origin), "rst")


def test_l2_reentry_cold_wait_clean(
        ng: Nginx, origin: Origin) -> None:
    run_reentry_test(ng, origin, _cold_wait_abort_site(origin), "clean")


def test_l2_reentry_cold_wait_control(
        ng: Nginx, origin: Origin) -> None:
    run_reentry_test(ng, origin, _cold_wait_abort_site(origin), "control")


def test_l2_reentry_purge_walk_poke(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _purge_walk_reentry_site(redis), "poke")


def test_l2_reentry_scan_walk_poke(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """BP-D1: the all-purge SCAN walk (redis_scan_del) parked on a warmed
    connection whose write event is active, then a client event."""
    run_reentry_test(ng, origin, _scan_walk_abort_site(redis), "poke")


def test_l2_reentry_admin_warm_poke(ng: Nginx, origin: Origin) -> None:
    """BP-D1: the admin warm ?url_file= park (warm_file_start, TEST_FAULTS
    .delay-fstat sleep in the thread task) with a client event while parked."""
    run_reentry_test(ng, origin, _admin_warm_abort_site(ng), "poke")


def test_l2_reentry_admin_purge_key_poke(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """BP-D1: the admin ?key= purge parked on the L2 delete, on a connection
    whose write event is active, then a client event."""
    run_reentry_test(ng, origin, _admin_purge_key_abort_site(redis), "poke")


def test_l2_reentry_purge_walk_rst(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _purge_walk_reentry_site(redis), "rst")


def test_l2_reentry_purge_walk_clean(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _purge_walk_reentry_site(redis), "clean")


def test_l2_reentry_purge_walk_control(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_reentry_test(ng, origin, _purge_walk_reentry_site(redis), "control")


# --------------------------------------------------------------------------- #
# Graceful shutdown while parked (CT-PARKED-SHUTDOWN): a reload with
# worker_shutdown_timeout frees an HTTP/1 request the backend op still holds.
# The HTTP/2 arms are controls: the h2 shutdown path waits for the stream.
# --------------------------------------------------------------------------- #

def test_l2_shutdown_redis_get_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_shutdown_test(ng, origin, _redis_get_abort_site(redis), "http1")


def test_l2_shutdown_redis_get_http2(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_shutdown_test(ng, origin, _redis_get_abort_site(redis), "http2")


def test_l2_shutdown_redis_get_graceful(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_shutdown_test(ng, origin, _redis_get_abort_site(redis), "graceful")


def test_l2_shutdown_cold_wait_http1(ng: Nginx, origin: Origin) -> None:
    run_shutdown_test(ng, origin, _cold_wait_abort_site(origin), "http1")


def test_l2_shutdown_redis_lock_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_shutdown_test(ng, origin, _redis_lock_abort_site(redis), "http1")


def test_l2_shutdown_redis_lock_early_teardown(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    # CT-SHUTDOWN-OWN-TIMEOUT-ARM. The lock op's L2 timeout (1s) falls after the
    # shutdown timer and before the reply, so an op that outlived its freed
    # request would end on its own timer. The cleanup tears it down at once: the
    # worker exits before the timer, and no timeout line is logged. (A GET or
    # lock op never ends by its own timeout once the request is freed.)
    run_shutdown_test(
        ng, origin, _redis_lock_abort_site(redis, timeout=own_timeout_ms()),
        "early_teardown")


def test_l2_shutdown_redis_purge_walk_own_timeout(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    # CT-SHUTDOWN-OWN-TIMEOUT-ARM. The one op that outlives its freed request:
    # an SSCAN tag walk suspended on its page's UNLINK. A reload with a short
    # worker_shutdown_timeout frees the request while the UNLINK is held; the
    # walk must be torn down when the UNLINK ends on its
    # own timeout (own_timeout arm) or on its reply (reply arm), and nginx must
    # then serve a purge and a GET and quit gracefully with no open socket.
    run_walk_timeout_test(
        ng, _sscan_walk_abort_site(redis, timeout=walk_timeout_ms()))


def test_l2_shutdown_redis_purge_all_own_timeout(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    # CT1222W-PURGE-KEY-L2-FAIL: the same for an ?all=1 walk suspended on a
    # page's UNLINK: a reload frees the request while the reply is held.
    run_walk_timeout_test(
        ng, _scan_walk_abort_site(redis, timeout=walk_timeout_ms()))


def test_l2_shutdown_memcached_get_http1(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_shutdown_test(ng, origin, _memcached_get_abort_site(mc), "http1")


# The arms above reload inside the vary-marker park, an L2 miss. These reload
# inside the object park, so the late reply is a hit and the resume would copy
# the stored value into the freed request's pool.

def test_l2_shutdown_redis_get_hit_http1(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    run_shutdown_test(ng, origin, _redis_get_abort_site(redis), "http1_hit",
                      hit=redis_hit_reply)


def test_l2_shutdown_memcached_get_hit_http1(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    run_shutdown_test(ng, origin, _memcached_get_abort_site(mc), "http1_hit",
                      hit=memcached_hit_reply)


# --------------------------------------------------------------------------- #
# HG-FOR-CONTROL-AUDIT-L2: one `cache_turbo audit:` line per admin mutation
# that parks on an L2 walk (PR #729). The line is written once, from the
# request's cleanup, so a walk that parks, completes, is cut off by the client
# or is aborted mid-walk must still produce exactly one.
# --------------------------------------------------------------------------- #

_AUDIT_MARK = "cache_turbo audit: "
_AUDIT_KEYS = ["action", "method", "client", "count", "status"]


def _audit_since(node: Nginx, off: int) -> list[str]:
    """Audit lines written to the node's error log since byte offset `off`."""
    try:
        with (node.root / "logs" / "error.log").open("rb") as fh:
            fh.seek(off)
            text = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    return [ln for ln in text.splitlines() if _AUDIT_MARK in ln]


def _audit_exactly_one(node: Nginx, off: int, forbid: list[str]) -> dict[str, str]:
    """Wait (bounded) for the audit line, then require exactly one in the log
    slice written since `off`, in the fixed field shape, carrying none of the
    `forbid` bytes (tag, key and query of the request)."""
    scale = sanitizer_time_scale()
    assert wait_for(lambda: _audit_since(node, off), timeout=10.0 * scale), \
        "no audit line within the deadline"
    time.sleep(0.3 * scale)        # a duplicate line would land in this window
    lines = _audit_since(node, off)
    assert len(lines) == 1, f"{len(lines)} audit lines, wanted 1: {lines!r}"
    line = lines[0]
    for needle in forbid:
        assert needle not in line, f"audit line leaks {needle!r}: {line!r}"
    pairs = [kv.split("=", 1)
             for kv in line.split(_AUDIT_MARK, 1)[1].split(" ")]
    # ordered keys, before dict(): a repeated key must not collapse silently
    assert [p[0] for p in pairs] == _AUDIT_KEYS, f"audit field shape: {line!r}"
    return {k: v for k, v in pairs}


def _audit_forbid(uri: str) -> list[str]:
    seed = _abort_walk_keys(ABORT_SSCAN_PREFIX, uri)[0][len(ABORT_SSCAN_PREFIX):]
    return [_abort_tag(uri), seed, "?tag", "?all", ABORT_SSCAN_PREFIX]


def test_l2_audit_tag_walk_completes_one_line(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """A POST ?tag= that parks on the SSCAN walk and completes writes exactly
    one audit line: count = members purged, status = the reply status."""
    site = _sscan_walk_abort_site(redis)
    with AbortRig(ng, site, "audit-done", 1) as rig:
        uri = rig.uris[0]
        # entering the rig runs site.arrange (fill), which seeds the set for
        # every rig uri; no anchor() call is needed. Prove it is nonempty.
        tkey = f"{ABORT_SSCAN_PREFIX}tag:{_abort_tag(uri)}"
        members = redis.cli("-n", ABORT_SSCAN_DB, "SCARD", tkey)
        assert members == str(ABORT_WALK_KEYS) and ABORT_WALK_KEYS > 0, \
            f"fixture: tag set holds {members} members, wanted {ABORT_WALK_KEYS}"
        off = _errlog_window_start(rig.node)
        status, _, body = Http1Client(
            rig.node.port, site.request_target(uri), site.method).read_response()
        site.verify(rig, uri, status, body)
        got = _audit_exactly_one(rig.node, off, _audit_forbid(uri))
        assert got == {"action": "purge_tag", "method": "POST",
                       "client": "127.0.0.1",
                       "count": str(json.loads(body)["purged"]),
                       "status": str(status)}, got
        assert got["count"] == str(ABORT_WALK_KEYS), got


def test_l2_audit_purge_all_walk_completes_one_line(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """A POST ?all=1 with L2 configured, parked on the SCAN walk, completes:
    exactly one audit line, count = the reply's "purged", status = reply."""
    site = _scan_walk_abort_site(redis)
    with AbortRig(ng, site, "audit-all", 1) as rig:
        uri = rig.uris[0]
        rig.anchor(uri)                        # writes this request's keys
        off = _errlog_window_start(rig.node)
        status, _, body = Http1Client(
            rig.node.port, site.request_target(uri), site.method).read_response()
        site.verify(rig, uri, status, body)
        got = _audit_exactly_one(rig.node, off, _audit_forbid(uri) + ["all=1"])
        assert got == {"action": "purge_all", "method": "POST",
                       "client": "127.0.0.1",
                       "count": str(json.loads(body)["purged"]),
                       "status": str(status)}, got


def test_l2_audit_tag_walk_http1_disconnect_one_line(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """Contract: a client disconnect does not cancel a parked admin L2 walk.
    The mutation completes, so the one audit line records it: all members,
    the reply status (200).

    Here the HTTP/1 client resets while the request is parked on the walk.
    A parked HTTP/1 request does not read its connection, so nginx learns of
    the reset only when the walk answers. Exactly one line."""
    site = _sscan_walk_abort_site(redis)
    with AbortRig(ng, site, "audit-h1", 1) as rig:
        uri = rig.uris[0]
        anchor = rig.anchor(uri)
        off = _errlog_window_start(rig.node)
        client = Http1Client(rig.node.port, site.request_target(uri),
                             site.method)
        anchor.wait_parked()
        client.abort_rst()
        anchor.settle()
        rig.node.wait_worker()
        got = _audit_exactly_one(rig.node, off, _audit_forbid(uri))
        assert (got["action"], got["method"], got["status"]) == \
            ("purge_tag", "POST", "200"), got
        assert got["count"] == str(ABORT_WALK_KEYS), got


def test_l2_audit_tag_walk_http2_disconnect_one_line(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """Contract: a client disconnect does not cancel a parked admin L2 walk.
    The mutation completes, so the one audit line records it: all members,
    the reply status (200), no key/tag/query bytes. (CI run 48649489492: the
    line carried status 200 and count 4, not 499.)

    An HTTP/2 RST_STREAM is sent while the request is parked on the walk. The
    proof that it arrived while parked is by time: it was sent before the
    walk's last held reply (the page's UNLINK) was released to nginx, so the
    reset cannot have followed the reply. Exactly one line."""
    site = _sscan_walk_abort_site(redis)
    with AbortRig(ng, site, "audit-h2", 1) as rig:
        rig.node.require_http2()
        uri = rig.uris[0]
        anchor = rig.anchor(uri)
        off = _errlog_window_start(rig.node)
        h2 = H2Client(rig.node.h2_port)
        h2.send_request(site.request_target(uri), site.method)
        anchor.wait_parked()
        h2.rst_stream()
        # Barrier: nginx handles the connection's frames in order, so the PING
        # ACK proves the RST_STREAM was processed. Only then is the hold's
        # release checked: it must still be in the future.
        h2.ping(b"auditbar")
        h2.wait_ping_ack(b"auditbar")
        acked = time.monotonic()
        released = anchor.proxy.wait_replied(anchor.commands[-1])
        assert acked < released, \
            f"RST_STREAM processed {acked - released:.3f}s after the reply was released"
        anchor.settle()
        h2.close()
        rig.node.wait_worker()
        got = _audit_exactly_one(rig.node, off, _audit_forbid(uri))
        assert got == {"action": "purge_tag", "method": "POST",
                       "client": "127.0.0.1",
                       "count": str(ABORT_WALK_KEYS), "status": "200"}, got


def test_l2_audit_tag_walk_aborted_on_page_two_counts_page_one(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """Contract: a client disconnect does not cancel a parked admin L2 walk
    (see the HTTP/2 test above). A multi-page tag walk whose client resets
    (HTTP/2) after page 1 settled and while page 2's SSCAN reply is held
    still runs to the end: one audit line with count = the members of page 1
    plus every later page (all of them) and status 200. The count is updated
    per settled page, so it keeps accumulating after the disconnect
    (CodeRabbit 4877243811).

    Page 2 is named by its SSCAN cursor, read from redis with the same
    command the walk sends for page 1 (same set, same state), and held at the
    proxy. The hold (1.5s, scaled) is released well inside the L2 read
    timeout (6s, scaled, set on this site), so the held read does not time
    out and end the walk early."""
    n = 700                                    # ~3 pages at COUNT 256
    scale = sanitizer_time_scale()
    base = _sscan_walk_abort_site(redis, timeout=f"{round(6.0 * scale * 1000)}ms")

    def db(*args: str) -> str:
        return redis.cli("-n", ABORT_SSCAN_DB, *args)

    def fill_many(rig: AbortRig) -> None:
        tkey = f"{ABORT_SSCAN_PREFIX}tag:{_abort_tag(rig.uris[0])}"
        with socket.create_connection(("127.0.0.1", redis.port), 5) as s:
            s.settimeout(20)
            s.sendall(_resp("SELECT", ABORT_SSCAN_DB))
            sel = b""
            while not sel.endswith(b"\r\n"):
                chunk = s.recv(64)
                assert chunk, "redis closed after SELECT"
                sel += chunk
            assert sel.startswith(b"+OK"), sel
            for lo in range(0, n, 350):
                cmd, replies = b"", 0
                for i in range(lo, min(lo + 350, n)):
                    m = f"{ABORT_SSCAN_PREFIX}{i:064x}"
                    cmd += _resp("SET", m, "v", "EX", "300")
                    cmd += _resp("SADD", tkey, m)
                    replies += 2
                s.sendall(cmd)
                buf = b""
                while buf.count(b"\r\n") < replies:
                    chunk = s.recv(65536)
                    assert chunk, "redis closed mid-pipeline"
                    buf += chunk

    site = dataclasses.replace(base, arrange=fill_many)
    with AbortRig(ng, site, "audit-p2", 1) as rig:
        try:
            rig.node.require_http2()
            uri = rig.uris[0]
            tkey = f"{ABORT_SSCAN_PREFIX}tag:{_abort_tag(uri)}"
            probe = db("SSCAN", tkey, "0", "COUNT", "256").split()
            cursor, page1 = probe[0], len(probe) - 1
            assert cursor != "0" and page1 > 0, \
                f"fixture: the set did not span two pages: {probe[:3]}"
            marker = _resp_args("SSCAN", tkey, cursor)     # page 2's SSCAN
            rig.proxy.watch([marker])
            rig.proxy.hold(marker, 1.5 * scale)
            off = _errlog_window_start(rig.node)
            h2 = H2Client(rig.node.h2_port)
            h2.send_request(site.request_target(uri), site.method)
            # Page 1 has settled (UNLINK answered and counted) before page 2's
            # SSCAN is sent; its reply is the one held.
            seen = rig.proxy.wait_seen(marker, timeout=15.0)
            h2.rst_stream()
            # Barrier: the PING ACK proves nginx processed the RST_STREAM
            # (frames of one connection are handled in order). It must arrive
            # while page 2's SSCAN reply is still held.
            h2.ping(b"auditbar")
            h2.wait_ping_ack(b"auditbar")
            assert time.monotonic() < seen + 1.5 * scale, \
                "RST_STREAM processed after the page-2 hold expired"
            h2.close()
            got = _audit_exactly_one(rig.node, off, _audit_forbid(uri))
            assert (got["action"], got["method"], got["status"]) == \
                ("purge_tag", "POST", "200"), got
            assert got["count"] == str(n), \
                f"count {got['count']} != all {n} members (page 1: {page1}): {got}"
            assert int(got["count"]) > page1, got
            rig.node.wait_worker()
        finally:
            db("FLUSHDB")


class _SlowL2Node(Nginx):
    """A fresh one-worker node, so that equal requests park side by side in one
    event loop. Its L2 timeouts outlast the proxy's reply delay."""

    def write_config(self, sr_off: bool = False) -> None:
        super().write_config(sr_off)
        conf = self.root / "conf" / "nginx.conf"
        text, count = re.subn(r"worker_processes \d+;", "worker_processes 1;",
                              conf.read_text(encoding="ascii"))
        assert count == 1, "the worker_processes line changed"
        assert "timeout=250ms" in text, "the L2 timeouts changed"
        conf.write_text(text.replace("timeout=250ms", "timeout=5s"),
                        encoding="ascii")


def _restart_burst(ng: Nginx, origin: Origin, slug: str, uri: str,
                   origin_uri: str, marker_get: bytes, *, vary: bool,
                   redis: RedisServer | None = None,
                   mc: MemcachedServer | None = None) -> None:
    """Prime `uri` on `ng`, then send 20 equal requests at once to a node with
    an empty L1 whose L2 replies are late, then one more. Every visitor must
    get the primed page, and the origin at most one request.

    The first request to resume stores the marker in L1. The others resume
    with their own marker answer in hand and an L1 that already has one: that
    answer is a marker, never the page."""
    headers = {"Accept-Language": "en"}
    status, primed, _ = fetch(ng.port, uri, headers)
    assert status == 200 and len(primed) > 2, (status, primed)
    if redis is not None:
        upstream = redis.port
        marker_key = l2_key(f"{uri}\x1fvarymark")
        object_key = l2_key(f"{uri}\x1fgen=0\x1flang2=en" if vary else uri)
        stored = redis.get_raw
    else:
        assert mc is not None
        upstream = mc.port
        marker_key = l2_key(f"{uri.partition('?')[0]}\x1fvarymark", "mc:")
        object_key = l2_key(uri.partition("?")[0]
                            + ("\x1fgen=0\x1flang2=en" if vary else ""), "mc:")
        stored = mc.get
    assert wait_for(lambda: stored(object_key) is not None), \
        "the primed page never reached L2"
    if vary:
        assert wait_for(lambda: stored(marker_key) is not None), \
            "the marker never reached L2"
    else:
        assert stored(marker_key) is None, "the control page has a marker"

    get = marker_get + marker_key.encode()
    proxy = DelayProxy(ng.port + PORT_OFFSETS["abort_proxy"], upstream)
    node = _SlowL2Node(ng.binary, ng.module, ng.root.parent / f"server-{slug}",
                       ng.port + PORT_OFFSETS["l2_memcached_cold_reader"],
                       ng.origin_port, ng.runner_raw, ng.single_process,
                       proxy.port if redis is not None else ng.redis_port,
                       memcached_port=(proxy.port if mc is not None
                                       else ng.memcached_port))
    burst = 20
    barrier = threading.Barrier(burst)

    def visit(_: int) -> tuple[int, str]:
        barrier.wait(30)
        code, body, _ = fetch(node.port, uri, headers)
        return code, body

    proxy.start()
    try:
        proxy.watch([get])
        proxy.delay = 0.4 * sanitizer_time_scale()
        node.write_config()
        node.config_test()
        node.start()
        before = origin.hits_for(origin_uri)
        with concurrent.futures.ThreadPoolExecutor(max_workers=burst) as pool:
            answers = list(pool.map(visit, range(burst)))
        parked = proxy.sighting(get).count
        assert parked >= 2, \
            f"only {parked} marker GET: no two requests were parked together"
        answers.append(fetch(node.port, uri, headers)[:2])
        wrong = [a for a in answers if a != (200, primed)]
        assert not wrong, (f"{len(wrong)} of {len(answers)} answers are not "
                           f"the primed page: {wrong[:3]}")
        fetched = origin.hits_for(origin_uri) - before
        assert fetched <= 1, f"the burst sent {fetched} requests to the origin"
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()
        proxy.stop()


def test_l2_redis_restart_burst_never_serves_marker(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """Equal requests to a restarted node all get the page, not the marker."""
    get = b"$3\r\nGET\r\n$67\r\n"
    try:
        _restart_burst(ng, origin, "marker-burst-redis",
                       "/cor5/marker-burst?v=al", "/marker-burst?v=al", get,
                       vary=True, redis=redis)
        _restart_burst(ng, origin, "marker-burst-redis-plain",
                       "/cor5/marker-burst-plain", "/marker-burst-plain", get,
                       vary=False, redis=redis)
    finally:
        redis.cli("FLUSHDB")


def test_l2_memcached_restart_burst_never_serves_marker(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """The same restart with Memcached as the shared cache."""
    _restart_burst(ng, origin, "marker-burst-mc", "/mc/marker-burst?v=al",
                   "/marker-burst?v=al", b"get ", vary=True, mc=mc)
    _restart_burst(ng, origin, "marker-burst-mc-plain",
                   "/mc/marker-burst-plain", "/marker-burst-plain", b"get ",
                   vary=False, mc=mc)


def test_l2_marker_under_object_key_is_a_miss(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """A marker found under a page's own key is not a page: the origin answers
    and that answer is cached. A two-byte page without headers is served."""
    try:
        primer = "/cor5/marker-as-page-primer?v=al"
        marker_key = l2_key(f"{primer}\x1fvarymark")
        assert fetch(ng.port, primer, {"Accept-Language": "en"})[0] == 200
        assert wait_for(lambda: redis.get_raw(marker_key) is not None), \
            "the marker never reached L2"
        marker = redis.get_raw(marker_key)
        assert marker is not None and marker[-2:] == b"\x04\x00", marker

        redis.set_raw(l2_key("/cor5/marker-as-page"), marker, 60000)
        before = origin.hits_for("/marker-as-page")
        status, page, headers = fetch(ng.port, "/cor5/marker-as-page")
        assert status == 200 and page != "\x04\x00" \
            and "x-cache" not in headers, (status, page, headers)
        assert origin.hits_for("/marker-as-page") == before + 1
        assert wait_for(lambda: (redis.get_raw(l2_key("/cor5/marker-as-page"))
                                 or b"").endswith(page.encode())), \
            "the page did not replace the marker in L2"
        status, again, headers = fetch(ng.port, "/cor5/marker-as-page")
        assert (status, again, headers.get("x-cache")) == (200, page, "HIT")
        assert origin.hits_for("/marker-as-page") == before + 1

        # The same shape with text in it: no header block, two body bytes.
        full = make_ctb5_blob(b"OK", location="/cor5/")
        bare = full[:12] + bytes(8) + full[20:92] + b"OK"
        key = l2_key("/cor5/two-byte-page")
        redis.set_raw(key, bare, 60000)
        before = origin.hits_for("/two-byte-page")
        for source in ("L2", "L1"):
            status, page, headers = fetch(ng.port, "/cor5/two-byte-page")
            assert (status, page, headers.get("x-cache")) == \
                (200, "OK", "HIT"), (source, status, page, headers)
            redis.cli("DEL", key)
        assert origin.hits_for("/two-byte-page") == before
    finally:
        redis.cli("FLUSHDB")
