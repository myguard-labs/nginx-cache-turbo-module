"""cache-turbo runtime tests — tune area.

Split out of ci/tools/test_runtime.py (MAINT-T1). Tests live here; the fixtures,
Origin/Nginx harness and helpers stay in test_runtime_base. test_runtime
star-imports this module, so every test stays reachable as
``test_runtime.<name>`` (run_named.py) and as a bare name inside run_all()
(lint-orphan-tests.py).
"""

from __future__ import annotations

import contextlib

# C1: a node with an HTTP/2 listener, and a client that sends any field byte.
from abort_fixture import AbortNode

# Underscore-prefixed names are NOT re-exported by `import *`, so the
# private helpers this module actually calls are imported explicitly.
from test_runtime_base import *
from test_runtime_base import (
    _bump_conn,
    _config_test_result,
)

from areas.hostile_http2 import H2Conn

# P4-3: the raw-socket reader. It lives in areas/l2.py beside the redis
# forged-blob tests; header injection is a WIRE defect and a parsing client
# would normalise the split away, so the memcached twin below must use the
# SAME instrument rather than a second, subtly weaker one.
from areas.l2 import _wire_response


def _fetch_encoded_origin_raw(port: int, path: str, ae: str):
    """Return the encoded representation bytes without client decoding."""
    _bump_conn()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT)
    try:
        conn.request("GET", path,
                     headers={"Accept-Encoding": ae, "Connection": "close"})
        response = conn.getresponse()
        body = response.read()
        return (response.status, body,
                {k.lower(): v for k, v in response.getheaders()})
    finally:
        conn.close()


def test_normalize_arg_order(ng: Nginx, origin: Origin) -> None:
    """v3-1: ?b=2&a=1 and ?a=1&b=2 normalize to one cache slot — the reordered
    second request is a HIT serving the first body, origin hit exactly once."""
    base = origin.hits_for("/order")
    s1, b1, h1 = fetch(ng.port, "/n/order?b=2&a=1")
    assert s1 == 200 and "x-cache" not in h1, "first request should miss to origin"
    _s2, b2, h2 = fetch(ng.port, "/n/order?a=1&b=2")
    assert h2.get("x-cache") == "HIT", \
        f"reordered args should HIT, got X-Cache={h2.get('x-cache')}"
    assert b2 == b1, "reordered request served a different body"
    assert origin.hits_for("/order") == base + 1, \
        f"origin hit {origin.hits_for('/order') - base} times (args not normalized to one key)"


def test_normalize_arg_order_many_permutations(ng: Nginx, origin: Origin) -> None:
    """R3-2 ordering equivalence. The sort is open-coded (a stack temp) and does
    not allocate on the key path. Without a repeated name the order it produces
    -- and therefore the cache key -- is the byte order of the whole tokens.

    Two params in two orders (test_normalize_arg_order above) cannot see an
    ordering divergence: almost any comparison-based sort agrees on a pair. This
    keys the SAME set of params in several genuinely different permutations and
    requires ONE entry and exactly ONE origin hit -- if any permutation produced
    a different order, that permutation would key a different slot and hit the
    origin a second time, which the hits_for() count catches even though the
    bodies would look interchangeable.

    The token set is chosen to exercise the parts of the comparator a random
    set would not:
      * `a`, `a1=1`, `aa=1`, `ab=10` share a prefix, so ordering is decided by
        the byte after the shorter name;
      * `c=1`/`c0=2` and `d=9`/`dd` differ only there as well;
      * mixed-length names make the memcmp min(len) truncation matter.

    No name occurs twice: arguments with one name keep the request order.
    """
    toks = ["a", "a1=1", "aa=1", "ab=10", "b=2", "c=1", "c0=2", "dd", "d=9", "e=0"]
    perms = [
        toks,                       # already sorted-ish input order
        list(reversed(toks)),       # worst case for insertion sort
        [toks[i] for i in (4, 0, 7, 2, 9, 1, 5, 3, 8, 6)],
        [toks[i] for i in (9, 8, 0, 6, 1, 7, 2, 5, 3, 4)],
        toks[5:] + toks[:5],        # rotation
    ]

    base = origin.hits_for("/permorder")
    bodies = []
    for i, perm in enumerate(perms):
        _, b, h = fetch(ng.port, "/n/permorder?" + "&".join(perm))
        if i == 0:
            assert "x-cache" not in h, "first permutation should miss to origin"
        else:
            assert h.get("x-cache") == "HIT", \
                f"permutation {i} keyed a DIFFERENT slot (X-Cache={h.get('x-cache')}): " \
                f"the sort order is not stable across input orders"
        bodies.append(b)

    assert len(set(bodies)) == 1, \
        "permutations served different bodies -- they did not share one entry"
    hits = origin.hits_for("/permorder") - base
    assert hits == 1, \
        f"origin hit {hits} times for {len(perms)} permutations of one param set; " \
        f"every permutation must normalize to one key"


def test_normalize_strips_tracking(ng: Nginx, origin: Origin) -> None:
    """Built-in denylist: utm_* and fbclid are dropped, so ?p=1&utm_source=x&
    fbclid=y collapses onto the same slot as a bare ?p=1."""
    base = origin.hits_for("/track")
    _, b1, h1 = fetch(ng.port, "/n/track?p=1")
    assert "x-cache" not in h1, "prime should miss to origin"
    _, b2, h2 = fetch(ng.port, "/n/track?p=1&utm_source=news&utm_medium=cpc&fbclid=z")
    assert h2.get("x-cache") == "HIT", \
        f"tracking-only diff should HIT, got X-Cache={h2.get('x-cache')}"
    assert b2 == b1, "tracking-laden request served a different body"
    assert origin.hits_for("/track") == base + 1, "tracking params were not stripped from the key"


def test_normalize_strip_custom(ng: Nginx, origin: Origin) -> None:
    """cache_turbo_normalize_strip adds exact ("sid") and prefix ("tmp_*")
    patterns on top of the defaults; a request differing only in those HITs."""
    base = origin.hits
    _, b1, h1 = fetch(ng.port, "/ns/page?keep=1")
    assert "x-cache" not in h1, "prime should miss to origin"
    _, b2, h2 = fetch(ng.port, "/ns/page?sid=abc&keep=1&tmp_foo=9&utm_source=x")
    assert h2.get("x-cache") == "HIT", \
        f"custom-stripped diff should HIT, got X-Cache={h2.get('x-cache')}"
    assert b2 == b1, "custom-stripped request served a different body"
    assert origin.hits == base + 1, "custom strip patterns not applied"


def test_normalize_strip_all(ng: Nginx, origin: Origin) -> None:
    """cache_turbo_normalize_strip "*" drops EVERY arg (a bare '*' is a
    zero-length prefix that matches every name), so wholly different query
    strings on the same path share one cache slot."""
    base = origin.hits
    _, b1, h1 = fetch(ng.port, "/na/x?anything=1&here=2")
    assert "x-cache" not in h1, "prime should miss to origin"
    _, b2, h2 = fetch(ng.port, "/na/x?totally=different&set=ofargs")
    assert h2.get("x-cache") == "HIT", \
        f"strip_all should collapse all args to one slot, got {h2.get('x-cache')}"
    assert b2 == b1, "strip_all served a different body"
    assert origin.hits == base + 1, "strip_all did not drop all args"


def test_normalize_distinct_args_differ(ng: Nginx, origin: Origin) -> None:
    """Guard against over-normalizing: a meaningful arg difference (a=1 vs a=2)
    must remain two distinct cache slots, not collapse to one."""
    base = origin.hits_for("/distinct")
    _, b1, h1 = fetch(ng.port, "/n/distinct?a=1")
    assert "x-cache" not in h1, "first should miss"
    _, b2, h2 = fetch(ng.port, "/n/distinct?a=2")
    assert "x-cache" not in h2, \
        f"a different value must MISS, got X-Cache={h2.get('x-cache')}"
    assert b2 != b1, "distinct args wrongly served the same cached body"
    assert origin.hits_for("/distinct") == base + 2, "both distinct args should reach origin"


# UA strings whose device class is unambiguous for the substring matcher.
_UA_MOBILE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
              "AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1")
_UA_DESKTOP = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
               "Chrome/124.0 Safari/537.36")


def test_normalize_vary_encoding(ng: Nginx, origin: Origin) -> None:
    """v3-4: cache_turbo_normalize_vary encoding splits the key by Accept-Encoding
    CLASS (br/gzip/identity). br and gzip get separate slots (each its own origin
    fetch); two br requests share one slot. The raw header still collapses to the
    class, so 'br, deflate' HITs the 'br' entry."""
    base = origin.hits
    _, b1, h1 = fetch(ng.port, "/ve/p", headers={"Accept-Encoding": "br"})
    assert "x-cache" not in h1, "first (br) request should miss to origin"
    _, b2, h2 = fetch(ng.port, "/ve/p", headers={"Accept-Encoding": "gzip"})
    assert "x-cache" not in h2, \
        f"gzip must be a separate slot from br, got X-Cache={h2.get('x-cache')}"
    assert b2 != b1, "gzip slot served the br body"
    assert origin.hits == base + 2, "br and gzip should each reach origin once"
    _, b3, h3 = fetch(ng.port, "/ve/p", headers={"Accept-Encoding": "br, deflate"})
    assert h3.get("x-cache") == "HIT", \
        f"second br request should HIT, got X-Cache={h3.get('x-cache')}"
    assert b3 == b1, "two br requests must share one slot"
    assert origin.hits == base + 2, "second br request wrongly hit origin"


def test_normalize_vary_device(ng: Nginx, origin: Origin) -> None:
    """v3-4: cache_turbo_normalize_vary device splits the key by User-Agent device
    class (mobile/desktop). A mobile and a desktop UA get separate slots; a second
    mobile UA (different mobile token) shares the mobile slot."""
    base = origin.hits
    _, b1, h1 = fetch(ng.port, "/vd/p", headers={"User-Agent": _UA_MOBILE})
    assert "x-cache" not in h1, "first (mobile) request should miss to origin"
    _, b2, h2 = fetch(ng.port, "/vd/p", headers={"User-Agent": _UA_DESKTOP})
    assert "x-cache" not in h2, \
        f"desktop must be a separate slot from mobile, got {h2.get('x-cache')}"
    assert b2 != b1, "desktop slot served the mobile body"
    assert origin.hits == base + 2, "mobile and desktop should each reach origin"
    # a different mobile UA (Android) still classes as mobile -> HIT the slot
    _, b3, h3 = fetch(ng.port, "/vd/p",
                      headers={"User-Agent": "Mozilla/5.0 (Linux; Android 13) Mobile"})
    assert h3.get("x-cache") == "HIT", \
        f"second mobile UA should HIT the mobile slot, got {h3.get('x-cache')}"
    assert b3 == b1, "two mobile UAs must share one slot"
    assert origin.hits == base + 2, "second mobile request wrongly hit origin"


def test_normalize_vary_both(ng: Nginx, origin: Origin) -> None:
    """v3-4: encoding and device compose — (br,mobile) and (gzip,desktop) are two
    distinct slots, and each repeats as a HIT of its own slot."""
    base = origin.hits
    br_mob = {"Accept-Encoding": "br", "User-Agent": _UA_MOBILE}
    gz_desk = {"Accept-Encoding": "gzip", "User-Agent": _UA_DESKTOP}
    _, b1, h1 = fetch(ng.port, "/vb/p", headers=br_mob)
    assert "x-cache" not in h1, "(br,mobile) should miss"
    _, b2, h2 = fetch(ng.port, "/vb/p", headers=gz_desk)
    assert "x-cache" not in h2, \
        f"(gzip,desktop) must be its own slot, got {h2.get('x-cache')}"
    assert b2 != b1, "(gzip,desktop) served the (br,mobile) body"
    assert origin.hits == base + 2, "both compose-buckets should reach origin"
    _, b3, h3 = fetch(ng.port, "/vb/p", headers=br_mob)
    assert h3.get("x-cache") == "HIT" and b3 == b1, "(br,mobile) repeat should HIT"
    _, b4, h4 = fetch(ng.port, "/vb/p", headers=gz_desk)
    assert h4.get("x-cache") == "HIT" and b4 == b2, "(gzip,desktop) repeat should HIT"
    assert origin.hits == base + 2, "compose-bucket repeats wrongly hit origin"


def test_normalize_vary_off_by_default(ng: Nginx, origin: Origin) -> None:
    """v3-4 regression guard: WITHOUT cache_turbo_normalize_vary (location /n/),
    differing Accept-Encoding and User-Agent must NOT split the key — the v3-1
    normalized key is byte-identical, so the second request HITs the first slot."""
    base = origin.hits_for("/voff")
    _, b1, h1 = fetch(ng.port, "/n/voff",
                      headers={"Accept-Encoding": "br", "User-Agent": _UA_MOBILE})
    assert "x-cache" not in h1, "prime should miss to origin"
    _, b2, h2 = fetch(ng.port, "/n/voff",
                      headers={"Accept-Encoding": "gzip", "User-Agent": _UA_DESKTOP})
    assert h2.get("x-cache") == "HIT", \
        ("vary off: differing encoding/device must still HIT one slot, "
         f"got X-Cache={h2.get('x-cache')}")
    assert b2 == b1, "vary off served a different body (key wrongly split)"
    assert origin.hits_for("/voff") == base + 1, "vary off must keep one slot regardless of headers"


def test_normalize_vary_encoding_zstd(ng: Nginx, origin: Origin) -> None:
    """v4-3 (issues V6): the encoding bucket ranks zstd ABOVE br — we ship
    http-zstd, which serves zstd whenever the client advertises it (winning over
    brotli/gzip). So zstd / br / gzip are three distinct slots, two zstd requests
    share one, and a zstd-only client never reads the identity slot. 'zstd, br'
    collapses to the zstd class (HITs the zstd entry, not br)."""
    base = origin.hits
    _, bz, hz = fetch(ng.port, "/ve/z", headers={"Accept-Encoding": "zstd"})
    assert "x-cache" not in hz, "first (zstd) request should miss to origin"
    _, bb, hb = fetch(ng.port, "/ve/z", headers={"Accept-Encoding": "br"})
    assert "x-cache" not in hb, \
        f"br must be a separate slot from zstd, got X-Cache={hb.get('x-cache')}"
    _, bg, hg = fetch(ng.port, "/ve/z", headers={"Accept-Encoding": "gzip"})
    assert "x-cache" not in hg, \
        f"gzip must be a separate slot, got X-Cache={hg.get('x-cache')}"
    assert len({bz, bb, bg}) == 3, "zstd/br/gzip must be three distinct slots"
    assert origin.hits == base + 3, "zstd/br/gzip should each reach origin once"

    # identity client (no Accept-Encoding) must not read the zstd entry
    _, bi, hi = fetch(ng.port, "/ve/z")
    assert "x-cache" not in hi, \
        f"zstd-only entry must not serve an identity client, got {hi.get('x-cache')}"
    assert bi not in (bz, bb, bg), "identity slot served an encoded-class body"

    # two zstd share one slot; 'zstd, br' collapses to the zstd class
    _, bz2, hz2 = fetch(ng.port, "/ve/z", headers={"Accept-Encoding": "zstd, br"})
    assert hz2.get("x-cache") == "HIT", \
        f"second zstd request should HIT the zstd slot, got X-Cache={hz2.get('x-cache')}"
    assert bz2 == bz, "two zstd requests must share one slot"


def test_invalid_normalize_vary_token(ng: Nginx) -> None:
    """v3-4: an unknown cache_turbo_normalize_vary token is rejected at config
    time (nginx -t fails) with a clear message, not silently ignored."""
    bad = ng.root.parent / "bad-vary"
    (bad / "conf").mkdir(parents=True, exist_ok=True)
    (bad / "logs").mkdir(parents=True, exist_ok=True)
    cfg = nginx_config(bad, ng.port, ng.module, ng.origin_port, 1)
    cfg = cfg.replace("cache_turbo_normalize_vary encoding;",
                      "cache_turbo_normalize_vary bogus;")
    (bad / "conf" / "nginx.conf").write_text(cfg, encoding="ascii")
    cmd = ng.runner + [str(ng.binary), "-p", str(bad),
                       "-c", str(bad / "conf" / "nginx.conf"), "-t"]
    r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=20,
                       env=config_check_env())
    assert r.returncode != 0, \
        f"invalid vary token 'bogus' was accepted by nginx -t:\n{r.stdout}"
    assert "invalid cache_turbo_normalize_vary" in r.stdout, \
        f"missing/odd diagnostic for bad vary token:\n{r.stdout}"


def test_auto_vary_encoding(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: a response `Vary: Accept-Encoding` makes the module
    learn the axis automatically (no operator config) -- exercised here on
    the two request-shapes the encoding axis can still actually distinguish
    from each other: TWO DIFFERENT unencoded classes (gzip, br) now share
    ONE slot (P1-1: see test_auto_vary_encoding_collapses_when_body_unencoded
    for that assertion in detail; every unencoded body collapses, so `gzip`
    and `br` requests against the SAME unencoded body land on the same slot
    exactly like `gzip` vs absent does), while re-fetching the same class
    keeps hitting that one shared slot.

    P1-1: this replaces the old assertion (gzip and br land on DISTINCT
    slots) -- response_encoded() proves the stored representation here is
    always identity, so that split was already dead weight before this
    change and is provably wrong to keep asserting after it. The genuinely
    encoded case (which the encoding axis DOES still key on, but which can
    never be observed as a HIT because response_encoded() refuses capture
    outright before classify_vary()'s bit ever matters -- see the module's
    own README note "encoding-keyed caching is never actually needed") is
    covered at the classify_vary() unit level, not here -- see
    ci/tests/unit/test_vary_gen.c's mirror_classify_encoding()."""
    base = origin.hits
    p = "/av/enc?v=ae"
    _, b1, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})  # cold -> origin
    _, b2, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})  # marker -> HIT
    assert b1 == b2, (b1, b2)
    _, b3, _ = fetch(ng.port, p, {"Accept-Encoding": "br"})    # collapsed: same slot
    assert b3 == b1, ("collapsed encoding axis: gzip and br must now share a slot",
                       b1, b3)
    _, b4, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})  # still that slot
    assert b4 == b1, (b4, b1)
    assert origin.hits - base == 1, origin.hits - base


def test_auto_vary_encoding_collapses_when_body_unencoded(ng: Nginx,
                                                            origin: Origin) -> None:
    """P1-1: response_encoded() proves the stored representation is always
    identity when the origin does NOT send Content-Encoding -- classify_vary()
    no longer sets VARY_ENCODING in that case, so two requests differing only
    in Accept-Encoding now share ONE slot instead of two. Same origin marker
    (v=ae, ordinary uncompressed body) as test_auto_vary_encoding above, which
    still proves the OLD per-class behaviour for a genuinely different
    Accept-Encoding pair (gzip vs br); this test uses gzip vs ABSENT to prove
    the axis is now inert end-to-end: one MISS, then a HIT, one origin hit
    total for both requests."""
    base = origin.hits
    p = "/av/enccollapse?v=ae"
    _, b1, h1 = fetch(ng.port, p, {"Accept-Encoding": "gzip"})       # cold -> origin
    assert h1.get("x-ct-status") == "MISS", \
        f"first request should MISS, got {h1.get('x-ct-status')}"
    _, b2, h2 = fetch(ng.port, p, {})                                # no AE header at all
    assert h2.get("x-ct-status") == "HIT", (
        "Accept-Encoding: gzip vs absent must now share one slot "
        f"(collapsed axis), got X-CT-Status={h2.get('x-ct-status')}")
    assert b1 == b2, ("collapsed encoding axis still split the slot", b1, b2)
    assert origin.hits - base == 1, (
        "collapsed encoding axis still hit the origin twice",
        origin.hits - base)


def test_auto_vary_encoding_precompressed_still_never_cached(
        ng: Nginx, origin: Origin) -> None:
    """P1-1 negative control: a genuinely pre-encoded response
    (response_encoded() == 1) must still never be cached at all -- the
    unconditional `!response_encoded(r)` leg of the capture gate
    (ngx_http_cache_turbo_filters.c, header_filter_capture) is untouched by
    this change and refuses capture BEFORE classify_vary()'s bit can ever
    matter, so this response can never become a HIT regardless of the
    Accept-Encoding axis -- exactly the same as before P1-1.

    This is the reachable half of the "encoded body still partitions by
    encoding" claim: since the response can never be served from cache, an
    end-to-end HIT/MISS test cannot observe classify_vary() actually setting
    VARY_ENCODING for it (the README already documents this: "an origin that
    pre-compresses its own response is refused outright ... so encoding-keyed
    caching is never actually needed"). The bit itself is still asserted at
    the unit level, in ci/tests/unit/test_vary_gen.c's
    mirror_classify_encoding().

    Uses the origin's dedicated `precompressed-vary` marker (gzip body + a
    real Vary: Accept-Encoding) rather than `/precompressed`, which sends no
    Vary at all -- this proves the refusal holds even when classify_vary()
    genuinely would key on the response's own Vary header."""
    base = origin.hits
    p = "/av/precompressed-vary"
    _, b1, h1 = _fetch_encoded_origin_raw(ng.port, p, "gzip")
    assert h1.get("x-ct-status") == "MISS", \
        f"pre-encoded response must MISS (never captured), got {h1.get('x-ct-status')}"
    assert h1.get("content-encoding") == "gzip", h1
    assert b1.startswith(b"\x1f\x8b"), b1
    _, b2, h2 = _fetch_encoded_origin_raw(ng.port, p, "gzip")  # SAME class, re-fetched
    assert h2.get("x-ct-status") == "MISS", (
        "pre-encoded response became a HIT -- the response_encoded() capture "
        f"refusal was bypassed, got X-CT-Status={h2.get('x-ct-status')}")
    assert h2.get("content-encoding") == "gzip", h2
    assert b2.startswith(b"\x1f\x8b"), b2
    assert b1 != b2, ("pre-encoded response was served from a stale slot", b1, b2)
    assert origin.hits - base == 2, (
        ("pre-encoded response should hit the origin on every request "
         "(never cached)"),
        origin.hits - base)


def test_key_encoded_origin_caches_and_keys_by_ae_class(ng: Nginx,
                                                          origin: Origin) -> None:
    """P3-2: cache_turbo_key_encoded_origin on (/avenc/) flips the all-or-
    nothing refusal test_auto_vary_encoding_precompressed_still_never_cached
    pins for the DEFAULT-OFF case -- an origin that always sends
    Content-Encoding: gzip/br/zstd with NO Vary header at all is captured
    instead of refused, and the object is reachable as a HIT to a client that
    accepts the same ae-class.

    Per coding, the first request MISSes and the second HITs the now-stored
    slot with the identical raw body and exact Content-Encoding. The origin
    marker embeds its monotonic counter into every fresh response, so equality
    also proves the second response really came from cache."""
    cases = (
        ("gzip", b"\x1f\x8b"),
        ("br", b"br:"),
        ("zstd", b"\x28\xb5\x2f\xfd"),
    )
    for coding, marker in cases:
        needle = f"/precompressed-{coding}?t=basic-{coding}"
        base = origin.hits_for(needle)
        p = f"/avenc{needle}"
        _, b1, h1 = _fetch_encoded_origin_raw(ng.port, p, coding)
        assert h1.get("x-ct-status") == "MISS", \
            f"{coding} first request should MISS, got {h1.get('x-ct-status')}"
        assert h1.get("content-encoding") == coding, h1
        assert b1.startswith(marker), (coding, b1)

        _, b2, h2 = _fetch_encoded_origin_raw(ng.port, p, coding)
        assert h2.get("x-ct-status") == "HIT", (
            "cache_turbo_key_encoded_origin on must capture and re-serve an "
            f"always-{coding} origin, got X-CT-Status={h2.get('x-ct-status')}")
        assert h2.get("content-encoding") == coding, (
            f"{coding} HIT lost or changed Content-Encoding", h2)
        assert b2.startswith(marker), (coding, b2)
        assert b1 == b2, (
            f"{coding} HIT served a different body than the captured MISS",
            b1, b2)
        assert origin.hits_for(needle) - base == 1, (
            f"{coding} origin should be hit exactly once",
            origin.hits_for(needle) - base)


def test_key_encoded_origin_sie_restores_content_encoding(
        ng: Nginx, origin: Origin) -> None:
    """AUD30-ENCODED-ORIGIN-CONTENT-ENCODING-LOSS: SIE restores the
    stamped coding together with the raw encoded body, and an incompatible
    request cannot consume that snapshot."""
    p = "/avencsie/precompressed-sieserve?t=encoded-sie"
    s0, b0, h0 = _fetch_encoded_origin_raw(ng.port, p, "gzip")
    assert s0 == 200 and h0.get("content-encoding") == "gzip", (s0, h0)
    assert b0.startswith(b"\x1f\x8b"), b0

    time.sleep(1.3)
    origin.fail = True
    try:
        s1, b1, h1 = _fetch_encoded_origin_raw(ng.port, p, "gzip")
        assert s1 == 200, s1
        assert h1.get("x-cache") == "STALE-IF-ERROR", h1
        assert h1.get("content-encoding") == "gzip", h1
        assert b1 == b0 and b1.startswith(b"\x1f\x8b"), (b0, b1)

        sn, bn, hn = _fetch_encoded_origin_raw(ng.port, p, "br")
        assert sn == 503, (sn, hn)
        assert hn.get("x-cache") != "STALE-IF-ERROR", hn
        assert hn.get("content-encoding") is None, hn
        assert bn == b"", bn
    finally:
        origin.fail = False
        drain_origin(origin)


def test_key_encoded_origin_serve_guard_refuses_wrong_ae_class(
        ng: Nginx, origin: Origin) -> None:
    """P3-2 MANDATORY SAFETY REQUIREMENT: the strict serve-side guard must
    refuse to serve a stamped origin-encoded blob to a client whose
    Accept-Encoding does not accept the stored coding -- belt-and-braces on
    top of the ae-class variant key, because vary.c:196-201 already
    documents ONE real bug where the variant hash ALONE let a zstd-only
    client read an identity entry.

    First request (Accept-Encoding: gzip) captures + stores the gzip body
    under the gzip variant slot. A second request from a client that sends
    Accept-Encoding: br (does NOT include gzip) must NOT receive that stored
    gzip body -- either it MISSes and gets its own fresh origin contact (the
    variant key correctly routed it away from the gzip slot), or, if it
    somehow reached the guard at the gzip slot, the guard's own refusal
    forces a fresh origin contact instead of serving cross-coding bytes. Both
    outcomes are observable the same way here: a SECOND origin contact and a
    body that differs from the gzip response (the origin marker's per-request
    counter proves it is not a replay of the same stored bytes)."""
    base = origin.hits_for("/precompressed")
    # A distinct query string from test_key_encoded_origin_caches_and_keys_by_
    # ae_class's plain /avenc/precompressed URL -- cache_turbo_key is
    # $request_uri on this location, so a shared path would let this test
    # observe the OTHER test's already-stored gzip slot instead of its own
    # cold state, order-coupling the two tests together.
    p = "/avenc/precompressed?t=guard"
    _, b_gzip, h_gzip = fetch(ng.port, p, {"Accept-Encoding": "gzip"})
    assert h_gzip.get("x-ct-status") == "MISS", \
        f"gzip cold fetch must MISS, got {h_gzip.get('x-ct-status')}"
    assert origin.hits_for("/precompressed") - base == 1, \
        origin.hits_for("/precompressed") - base

    _, b_br, h_br = fetch(ng.port, p, {"Accept-Encoding": "br"})
    assert h_br.get("x-ct-status") != "HIT", (
        ("a br-only client got X-CT-Status=HIT against a gzip-class stored "
         "blob -- the serve-side ae-class guard did not refuse it"),
        h_br.get("x-ct-status"))
    assert b_br != b_gzip, (
        ("a br-only client received the gzip-class stored body -- the "
         "serve-side ae-class guard did not refuse a cross-coding serve"),
        b_gzip, b_br)
    assert origin.hits_for("/precompressed") - base == 2, (
        ("a br-only client must cause a fresh origin contact, never be "
         "served the gzip-class blob (guard failed open)"),
        origin.hits_for("/precompressed") - base)


def test_key_encoded_origin_requires_auto_vary(ng: Nginx) -> None:
    """P3-2: cache_turbo_key_encoded_origin depends entirely on the auto_vary
    variant-keying machinery to separate ae-classes (the capture gate force-
    sets VARY_ENCODING into ctx->vary_bits, but filters.c only stores/serves
    a variant at all when clcf->auto_vary is ALSO on -- without it the object
    would silently store under the BASE key regardless of the forced bit,
    defeating the whole point of forcing it). Config must be REJECTED
    (nginx -t fails) rather than silently no-op or rely on the serve-side
    guard alone -- see the config-merge check's own comment in
    ngx_http_cache_turbo_conf.c for why this is a hard error, not a warning
    like the double-partition case."""
    anchor = (
        "            cache_turbo_auto_vary on;\n"
        "            cache_turbo_key_encoded_origin on;\n"
    )
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1, ng.redis_port,
        ng.redis_auth_port, ng.redis_password, ng.redis_tls_port,
        ng.redis_tls_ca, ng.memcached_port), \
        f"test fixture missing anchor {anchor!r}"

    r = _config_test_result(
        ng, lambda c: c.replace(
            anchor,
            "            cache_turbo_auto_vary off;\n"
            "            cache_turbo_key_encoded_origin on;\n",
            1))
    assert r.returncode != 0, (
        "cache_turbo_key_encoded_origin on + cache_turbo_auto_vary off was "
        f"accepted by nginx -t (must be rejected):\n{r.stdout}")
    assert "requires cache_turbo_auto_vary" in r.stdout, \
        f"missing/odd diagnostic for the auto_vary requirement:\n{r.stdout}"

    # positive control: the pristine fixture (auto_vary on + key_encoded_origin
    # on, unmodified) is accepted -- proves the rejection above is about the
    # auto_vary/off combination specifically, not key_encoded_origin itself.
    r = _config_test_result(
        ng, lambda c: c, expect_unchanged=True)
    assert r.returncode == 0, (
        "the pristine fixture (auto_vary on + key_encoded_origin on) was "
        f"rejected by nginx -t:\n{r.stdout}")


def test_auto_vary_marker_probe_selects_correct_variant(ng: Nginx,
                                                          origin: Origin) -> None:
    """S231-PERF-VARYLOCK pin: the vary-marker probe now runs inside the SAME
    zone-mutex critical section as the main L1 lookup (previously its own
    separate lock/unlock pair). Re-assert the marker probe's actual job —
    correct HIT/MISS + variant selection across THREE distinct variant
    classes on one URL, interleaved so a wrong fold (e.g. always resolving to
    whichever variant happened to be looked up last, or the base key never
    updating) would show up as a MISS where a HIT is expected or as one
    variant's body leaking into another's slot. X-CT-Status is the canary
    (not just body equality — see test_auto_vary_language_primary_subtag_shares
    for why body-only assertions are not a real oracle here).

    P1-1: switched from Accept-Encoding to Origin (v=or, an unbounded raw-
    value axis with three arbitrary distinct values) -- the encoding axis
    now collapses for this endpoint's unencoded body (see
    test_auto_vary_encoding_collapses_when_body_unencoded), so it can no
    longer produce three genuinely distinct slots. The marker-probe/lock
    mechanism this test targets is axis-agnostic; Origin exercises the exact
    same vary_prepare/vary_apply code path test_auto_vary_origin covers."""
    base = origin.hits_for("/vlock?v=or")
    p = "/av/vlock?v=or"
    a = {"Origin": "https://a.example"}
    b = {"Origin": "https://b.example"}
    c = {"Origin": "https://c.example"}

    # First touch of each variant: no marker yet (or a marker for a DIFFERENT
    # variant) -> MISS, one origin hit each.
    _, a1, ha1 = fetch(ng.port, p, a)
    assert ha1.get("x-ct-status") == "MISS", \
        f"origin-a cold fetch must MISS, got {ha1.get('x-ct-status')}"
    _, b1, _ = fetch(ng.port, p, b)
    _, c1, _ = fetch(ng.port, p, c)
    assert origin.hits_for("/vlock?v=or") - base == 3, \
        origin.hits_for("/vlock?v=or") - base

    # Re-probe each variant, interleaved (not sequential re-hits of the same
    # one) so the marker lookup must resolve the RIGHT variant key every time,
    # not just "the last one resolved". Each must now HIT its own slot and
    # never cross-serve another variant's body.
    _, a2, ha2 = fetch(ng.port, p, a)
    _, c2, hc2 = fetch(ng.port, p, c)
    _, b2, hb2 = fetch(ng.port, p, b)

    assert ha2.get("x-ct-status") == "HIT", f"origin-a re-fetch must HIT, got {ha2}"
    assert hb2.get("x-ct-status") == "HIT", f"origin-b re-fetch must HIT, got {hb2}"
    assert hc2.get("x-ct-status") == "HIT", f"origin-c re-fetch must HIT, got {hc2}"

    assert a1 == a2, ("origin-a slot changed body across HIT", a1, a2)
    assert b1 == b2, ("origin-b slot changed body across HIT", b1, b2)
    assert c1 == c2, ("origin-c slot changed body across HIT", c1, c2)

    assert a1 != b1 and a1 != c1 and b1 != c1, \
        ("two variants shared a slot", a1, b1, c1)

    # No new origin hits: every second-round request must have resolved via
    # its own marker + variant key, not fallen back to the base key.
    assert origin.hits_for("/vlock?v=or") - base == 3, (
        ("a marker-probe/main-lookup fold regression sent a HIT-eligible "
         "variant back to origin"),
        origin.hits_for("/vlock?v=or") - base)


def _c3vm_markers(ng: Nginx) -> int:
    """C3: read the live `markers` gauge for the isolated c3vmz zone (see
    nginx_config.py's c3vmz comment for why this needs its own admin
    endpoint rather than reading /_cache, which reports `main` -- shared by
    every other auto-Vary test in this suite, so it is not a clean
    baseline)."""
    import json
    _, b, _ = fetch(ng.port, "/_cache_c3vm")
    return int(json.loads(b)["markers"])


def test_c3_marker_counter_tracks_store_and_purge(ng: Nginx, origin: Origin) -> None:
    """C3: `markers` (the zone-wide L1 auto-Vary marker presence gauge that
    gates vary_apply()'s lock-held probe, see access_l1()) goes up by exactly
    one on a genuine first-time marker classification, does NOT double-count
    a REFRESH of that same marker (a second variant on the same base --
    marker_store()'s own comment: "the marker is refreshed on every variant
    store"), and returns to its pre-test baseline once purge-all has dropped
    every node in the zone -- exercising ngx_http_cache_turbo_shm_drop_
    locked(), one of the three node-free sites the decrement is gated on
    (the other two are ngx_http_cache_turbo_shm_evict_one()'s two take
    sites, covered by the C unit harness's existing LRU-eviction coverage
    instead -- this suite has no reliable way to force an eviction on demand
    without flaking on box load).

    Delta-based against whatever `markers` already reads, not an assumed 0:
    run_named.py / a redis+mc sweep can invoke run_all() more than once
    against the same nginx process, and c3vmz is a real cache_turbo_zone
    that persists across those calls."""
    before = _c3vm_markers(ng)

    _, _, h1 = fetch(ng.port, "/avc3/store1?v=or&t=c3a",
                      {"Origin": "https://a.example"})
    assert h1.get("x-ct-status") == "MISS", f"cold fetch must MISS, got {h1}"

    after_store = _c3vm_markers(ng)
    assert after_store == before + 1, (
        ("a genuine first-time marker classification must bump `markers` by "
         "exactly one"), before, after_store)

    _, _, h2 = fetch(ng.port, "/avc3/store1?v=or&t=c3a",
                      {"Origin": "https://b.example"})
    assert h2.get("x-ct-status") == "MISS", f"second variant must MISS, got {h2}"
    after_refresh = _c3vm_markers(ng)
    assert after_refresh == after_store, (
        ("a marker REFRESH (second variant classified on the SAME base URL) "
         "must not bump `markers` again -- only a genuine new node may"),
        after_store, after_refresh)

    s, _, _ = fetch(ng.port, "/_cache_c3vm?all=1", method="POST")
    assert s == 200, f"purge-all status {s}"

    after_purge = _c3vm_markers(ng)
    assert after_purge == before, (
        ("`markers` must return to its pre-test baseline once purge-all has "
         "dropped every node in the zone, the marker included"),
        before, after_purge)


def test_c3_auto_vary_resolves_variants_with_marker_gate_active(
        ng: Nginx, origin: Origin) -> None:
    """C3 correctness re-proof of test_auto_vary_marker_probe_selects_
    correct_variant, run through /avc3/ (the counter-gated path) instead of
    /av/. The first fetch of each variant runs while this exact base key's
    marker does not exist yet (a genuine cold classification -- `markers`
    for the ZONE may already be > 0 from other tests, but not for THIS base
    key), so vary_apply() itself does the classifying; every fetch after
    that has a real marker resident, so the gate takes the `markers != 0`
    branch and the real lock-held probe must select the correct variant
    every time -- interleaved (not sequential re-hits of the same one) so a
    wrong fold could not hide behind "always the last one resolved"."""
    needle = "gatevariant?v=or&t=c3b"
    base = origin.hits_for(needle)
    p = "/avc3/gatevariant?v=or&t=c3b"
    a = {"Origin": "https://a2.example"}
    b = {"Origin": "https://b2.example"}
    c = {"Origin": "https://c2.example"}

    _, a1, ha1 = fetch(ng.port, p, a)
    assert ha1.get("x-ct-status") == "MISS", \
        f"origin-a cold fetch must MISS, got {ha1.get('x-ct-status')}"
    _, b1, _ = fetch(ng.port, p, b)
    _, c1, _ = fetch(ng.port, p, c)
    assert origin.hits_for(needle) - base == 3, \
        origin.hits_for(needle) - base

    _, a2, ha2 = fetch(ng.port, p, a)
    _, c2, hc2 = fetch(ng.port, p, c)
    _, b2, hb2 = fetch(ng.port, p, b)

    assert ha2.get("x-ct-status") == "HIT", f"origin-a re-fetch must HIT, got {ha2}"
    assert hb2.get("x-ct-status") == "HIT", f"origin-b re-fetch must HIT, got {hb2}"
    assert hc2.get("x-ct-status") == "HIT", f"origin-c re-fetch must HIT, got {hc2}"

    assert a1 == a2, ("origin-a slot changed body across HIT", a1, a2)
    assert b1 == b2, ("origin-b slot changed body across HIT", b1, b2)
    assert c1 == c2, ("origin-c slot changed body across HIT", c1, c2)
    assert a1 != b1 and a1 != c1 and b1 != c1, \
        ("two variants shared a slot", a1, b1, c1)

    assert origin.hits_for(needle) - base == 3, (
        ("a marker-gate/probe interaction sent a HIT-eligible variant back "
         "to origin"),
        origin.hits_for(needle) - base)


def test_auto_vary_encoding_same_class_shares(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: two Accept-Encoding headers in the same bucket (gzip and
    'gzip, deflate' both classify gzip) share one slot -> one origin hit."""
    base = origin.hits_for("/encsame?v=ae")
    p = "/av/encsame?v=ae"
    _, b1, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})
    _, b2, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip, deflate"})
    assert b1 == b2, (b1, b2)
    assert origin.hits_for("/encsame?v=ae") - base == 1, origin.hits_for("/encsame?v=ae") - base


def test_auto_vary_device(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: User-Agent` splits by the coarse device class."""
    base = origin.hits_for("/dev?v=ua")
    p = "/av/dev?v=ua"
    mob = {"User-Agent": "Mozilla/5.0 (iPhone; CPU) Mobile"}
    dsk = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
    _, m1, _ = fetch(ng.port, p, mob)
    _, m2, _ = fetch(ng.port, p, mob)
    _, d1, _ = fetch(ng.port, p, dsk)
    _, d2, _ = fetch(ng.port, p, dsk)
    assert m1 == m2 and d1 == d2, (m1, m2, d1, d2)
    assert m1 != d1, ("mobile and desktop shared a slot", m1, d1)
    assert origin.hits_for("/dev?v=ua") - base == 2, origin.hits_for("/dev?v=ua") - base


def _ok(port: int, path: str, headers: dict | None = None):
    """fetch() that requires a 200: an error page must not count as a variant."""
    status, body, h = fetch(port, path, headers)
    assert status == 200, (path, headers, status, body)
    return status, body, h


def test_auto_vary_language(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: Accept-Language` splits by the LANG axis class
    (the first language tag, not the raw header)."""
    base = origin.hits_for("/lang?v=al")
    p = "/av/lang?v=al"
    _, e1, _ = _ok(ng.port, p, {"Accept-Language": "en"})
    _, e2, _ = _ok(ng.port, p, {"Accept-Language": "en"})
    _, f1, _ = _ok(ng.port, p, {"Accept-Language": "fr"})
    assert e1 == e2, (e1, e2)
    assert e1 != f1, ("en and fr shared a slot", e1, f1)
    assert origin.hits_for("/lang?v=al") - base == 2, origin.hits_for("/lang?v=al") - base


def test_swr_preserves_auto_vary_language(ng: Nginx, origin: Origin) -> None:
    """ADMIN-WARM-AUTH-FORWARD boundary: the strict header allowlist is for
    admin warms only. An SWR refresh must retain Accept-Language so its
    response replaces the stale `en` variant rather than populating the
    absent-language slot.

    A single-language test cannot see this: with only `en` ever requested, a
    refresh landing in either slot produces the same MISS -> HIT -> stale ->
    refresh -> fresh-HIT sequence the assertions below observe. Priming a
    second, absent-Accept-Language representation on the same cache key gives
    slot segregation an observable: `_fresh_language_hit` below requires the
    `en`-header fetch to return a fresh HIT whose body differs from `body0`
    (the ORIGINAL `en` body). Origin bodies are bare global `gen-{n}`
    counters with no language identity, so this is satisfied by the `en`
    slot getting ANY new generation, INCLUDING one that leaked in from the
    absent-language slot's own refresh -- it is not a standalone leak
    detector. It still means a refresh landing in the wrong slot (leaving
    the `en` slot never refreshed) times this test out here, which is the
    only way this test's timing can actually distinguish "the `en` refresh
    happened" from "it did not"."""
    path = "/langswr?v=al"
    uri = "/avswr" + path
    headers = {"Accept-Language": "en"}
    no_lang_headers: dict[str, str] = {}

    s0, body0, h0 = fetch(ng.port, uri, headers)
    assert s0 == 200 and h0.get("x-ct-status") == "MISS", (s0, h0)
    # The stale-serveable window starts HERE, at entry creation -- not at the
    # sleep below. Everything between this point and the budget assertion
    # (the warm-up wait_for and the two priming fetches) eats into it and
    # must be counted, not just sleep+polls.
    t_entry = time.monotonic()

    warm_observations: list[str] = []

    def _warm_to_hit() -> bool:
        """Establish a fresh HIT to prime the `en` cache slot for the stale
        test. Every poll is recorded so a failure shows WHAT each poll saw
        (status/X-CT-Status/body), not just that none was a HIT."""
        status, body, response_headers = fetch(ng.port, uri, headers)
        warm_observations.append(
            f"+{time.monotonic() - t_entry:.3f}s status={status} "
            f"x-ct-status={response_headers.get('x-ct-status')!r} "
            f"same_body={body == body0} body={body[:40]!r}")
        return (response_headers.get("x-ct-status") == "HIT"
                and body == body0)

    # The HIT must land inside the entry's fresh window. Freshness is
    # `now < fresh_until` on a ONE-SECOND clock, so an entry stored late in a
    # second is fresh for only the rest of that second whatever the TTL
    # rounds to; AVSWR_FRESH_TTL_S is 2s so that window is >= 1s at any
    # store offset (CT-SWR-AVL-WARMUP-FLAKE). The oracle is unchanged:
    # same-generation body AND a HIT.
    assert wait_for(_warm_to_hit, timeout=2.0, interval=0.05), \
        (f"warm-up fetch never became a HIT (body0={body0[:40]!r}); "
         "per-poll observations:\n  " + "\n  ".join(warm_observations))

    # Prime the SECOND, absent-Accept-Language slot on the same cache key.
    # Its ONLY job is the MISS + distinct-body assertion immediately below:
    # that is what proves auto-Vary segregates the two representations at
    # all. The slot is never read again -- see the note at the end of this
    # test for why the later absent-language assertion was dropped -- so its
    # own independent SWR/TTL behaviour after this point is irrelevant here.
    s0n, body0n, h0n = fetch(ng.port, uri, no_lang_headers)
    assert s0n == 200 and h0n.get("x-ct-status") == "MISS", (s0n, h0n)
    assert body0n != body0, \
        ("absent-language priming fetch shared the `en` slot's body -- "
         "auto-Vary is not segregating by Accept-Language at all", body0n, body0)

    # /avswr/'s serveable window is TOTAL from entry creation
    # (fresh_ttl * stale_mult), not fresh_ttl PLUS a separate stale budget --
    # see ngx_http_cache_turbo_stale_ttl() (src/ngx_http_cache_turbo_swr.c).
    # Both constants are imported from the fixture that emits the directives
    # (AVSWR_* in ci/tools/nginx_config.py), so editing the location updates
    # this budget instead of letting a restated literal drift out of sync.
    #
    # THE WINDOW DOES NOT SCALE. It is nginx wall-clock: under a sanitizer
    # build the module still expires the entry after AVSWR_STALE_WINDOW_S real
    # seconds. Anything on this test's side that scales therefore eats the
    # ASan margin rather than preserving it, so:
    #
    #   * the sleep is UNSCALED. Its only job is to cross a wall-clock
    #     AVSWR_FRESH_TTL_S boundary, and TTL + 0.15s crosses it at every
    #     scale and store offset. Scaling it (the pre-fix code used 1.3 *
    #     scale) bought nothing and cost 1.3s of window under ASan.
    #   * the two wait_for() timeouts are DERIVED from what is left of the
    #     window, not a fixed 1.0s (a fixed 1s lost the refresh-reached-origin
    #     poll on a CPU-starved runner: the refresh was only slow, not absent,
    #     and ~7s of window were still unused). wait_for() scales its timeout
    #     internally, so the per-poll value is divided by the scale; the
    #     budget below multiplies it back, so the sum of both worst-case polls
    #     plus SLACK_S for the final fetch still lands inside the window.
    #     POLL_MIN_S keeps the old floor, so a window that is too small fails
    #     the loud assert below rather than silently shrinking the polls.
    #     The same-generation oracle is untouched: the polls still require
    #     origin.hits_for(path) > after_priming and a fresh `en` HIT whose
    #     body differs from body0.
    #
    # Budget also counts elapsed_s (the warm-up wait_for plus the two priming
    # fetches, measured from t_entry above) since that time is spent inside
    # the same window before the sleep even starts. Fail loudly, up front, if
    # that ever stops holding, instead of discovering it later as a flaky
    # EXPIRED.
    sleep_s = AVSWR_FRESH_TTL_S + 0.15
    slack_s = 1.0
    poll_min_s = 1.0
    elapsed_s = time.monotonic() - t_entry
    scale = sanitizer_time_scale()
    poll_timeout_s = max(
        poll_min_s,
        (AVSWR_STALE_WINDOW_S - elapsed_s - sleep_s - slack_s) / (2 * scale))
    poll_budget_s = poll_timeout_s * scale * 2
    total_budget_s = elapsed_s + sleep_s + poll_budget_s
    assert total_budget_s < AVSWR_STALE_WINDOW_S, \
        (f"test timing budget ({total_budget_s:.2f}s: setup={elapsed_s:.2f}s + "
         f"sleep={sleep_s:.2f}s + "
         f"polls={poll_budget_s:.2f}s at scale "
         f"{sanitizer_time_scale():g}) does not fit inside the "
         f"{AVSWR_STALE_WINDOW_S:.2f}s stale-serveable window (fresh_ttl="
         f"{AVSWR_FRESH_TTL_S}s * stale_mult={AVSWR_STALE_MULT}) -- the "
         "object can expire mid-test before the assertions below ever run",
         total_budget_s, AVSWR_STALE_WINDOW_S)

    # Cross the wall-clock fresh boundary to trigger SWR. Deliberately not
    # scaled -- see the budget block above.
    time.sleep(sleep_s)

    def _not_expired_or_miss(response_headers: dict) -> None:
        """`en`'s slot must stay on the SWR stale-serve/background-refresh
        path for the whole test. Two other statuses look superficially
        similar but are NOT that path, and would make the mutation-B control
        (dropping Accept-Language in warm_rebuild_headers) silently
        untestable:

        MISS: the slot was evicted from L1 entirely (a true cold miss).

        EXPIRED (NGX_HTTP_CACHE_TURBO_ST_EXPIRED, access.c): the entry was
        found PAST its own stale_until -- past the whole stale-serveable
        window, not just past the fresh TTL -- so access_l1 falls through to
        the L2-consult/origin path and refetches SYNCHRONOUSLY on the
        client's own request. That path never calls warm_one() /
        warm_rebuild_headers() at all, so it cannot exercise (or catch a
        regression of) the header-forwarding this test's docstring is
        about."""
        status = response_headers.get("x-ct-status")
        assert status not in ("MISS", "EXPIRED"), \
            (f"the `en` slot left the SWR stale-serve window (status="
             f"{status!r}): the object aged out of the stale-serveable "
             "window and took the synchronous refetch path instead of the "
             "background-refresh path this test needs", response_headers)

    after_priming = origin.hits_for(path)

    def _refresh_fired() -> bool:
        _status, _body, response_headers = fetch(ng.port, uri, headers)
        _not_expired_or_miss(response_headers)
        return origin.hits_for(path) > after_priming

    assert wait_for(_refresh_fired, timeout=poll_timeout_s, interval=0.1), \
        "Accept-Language SWR refresh never reached the origin"

    def _fresh_language_hit() -> bool:
        _status, body, response_headers = fetch(ng.port, uri, headers)
        _not_expired_or_miss(response_headers)
        return (response_headers.get("x-ct-status") == "HIT"
                and body != body0)

    assert wait_for(_fresh_language_hit, timeout=poll_timeout_s, interval=0.1), \
        ("SWR refreshed a different auto-Vary slot; the `en` variant never "
         "became a fresh HIT")
    # The two-representation dance above (priming an absent-language slot,
    # then driving the `en` slot through SWR) is what actually exercises
    # slot segregation: if the `en` refresh's own generation had leaked into
    # the absent-language slot, `_fresh_language_hit` above would already
    # have failed, because that HIT is scoped to the `en`-header fetch and
    # requires a body distinct from `body0`. A further "does the
    # absent-language slot carry the `en` refresh's body" assertion here was
    # measured (by rebuilding with Accept-Language dropped from
    # warm_rebuild_headers, and separately with cache_turbo_auto_vary off)
    # to never be reached: both controls already go red earlier, at the
    # priming MISS assertion and at _fresh_language_hit above respectively.
    # An assertion that never gets to run is not an oracle, so it is not
    # kept here -- see PR #498 review for the measurement.


def test_auto_vary_language_primary_subtag_shares(ng: Nginx,
                                                    origin: Origin) -> None:
    """S7: under `cache_turbo_vary_language primary` (/avprimary/) LANG folds
    to the primary-subtag CLASS, so `en-US,en;q=0.9` and
    `en-GB,en;q=0.8` -- distinct raw headers, same primary subtag `en` -- now
    SHARE one slot -> a single origin hit. This is the actual fix: before S7
    the raw fold gave each browser locale string its own variant, blowing up
    the keyspace on an i18n site for representations that are byte-identical.
    Canary: $cache_turbo_status (echoed as X-CT-Status) is HIT on the second
    request, not just "body matches"."""
    base = origin.hits_for("/langshare?v=al")
    p = "/avprimary/langshare?v=al"
    s1, b1, h1 = fetch(ng.port, p, {"Accept-Language": "en-US,en;q=0.9"})
    s2, b2, h2 = fetch(ng.port, p, {"Accept-Language": "en-GB,en;q=0.8"})
    assert s1 == 200 and s2 == 200, (s1, s2)
    assert b1 == b2, ("en-US and en-GB did not share a slot", b1, b2)
    # The canary the docstring promises. Body identity alone is equally
    # satisfied by two independent origin misses returning the same bytes;
    # only the HIT proves en-GB landed on the slot en-US filled.
    assert h1.get("x-ct-status") == "MISS", \
        f"en-US should prime the 'en' class slot, got {h1.get('x-ct-status')}"
    assert h2.get("x-ct-status") == "HIT", \
        ("en-GB must HIT the slot en-US filled, not re-fetch an identical body",
         h2.get("x-ct-status"))
    assert origin.hits_for("/langshare?v=al") - base == 1, \
        ("en-US and en-GB should fold to one 'en' class -> one origin hit",
         origin.hits_for("/langshare?v=al") - base)


def test_auto_vary_language_different_primary_splits(ng: Nginx,
                                                       origin: Origin) -> None:
    """S7 negative guard: `en` and `de` are DIFFERENT primary subtags and must
    still SPLIT into distinct slots -- proves the fold isn't over-collapsing
    everything to one class."""
    base = origin.hits_for("/langsplit?v=al")
    p = "/avprimary/langsplit?v=al"
    _, en1, _ = _ok(ng.port, p, {"Accept-Language": "en-US,en;q=0.9"})
    _, en2, _ = _ok(ng.port, p, {"Accept-Language": "en-GB,en;q=0.8"})
    _, de1, _ = _ok(ng.port, p, {"Accept-Language": "de-DE,de;q=0.9"})
    assert en1 == en2, ("en variants should still share", en1, en2)
    assert en1 != de1, ("en and de shared a slot", en1, de1)
    assert origin.hits_for("/langsplit?v=al") - base == 2, origin.hits_for("/langsplit?v=al") - base


def test_auto_vary_language_first_tag(ng: Nginx, origin: Origin) -> None:
    """C1: by default LANG folds to the whole FIRST tag. `en-US,en;q=0.9` and
    `EN-us,fr;q=0.8` share one slot; `en-GB` and a bare `en` each get their
    own, because the origin may answer them differently."""
    base = origin.hits_for("/langtag?v=al")
    p = "/av/langtag?v=al"
    _, us1, h1 = _ok(ng.port, p, {"Accept-Language": "en-US,en;q=0.9"})
    _, us2, h2 = _ok(ng.port, p, {"Accept-Language": "EN-us,fr;q=0.8"})
    assert (h1.get("x-ct-status"), h2.get("x-ct-status")) == ("MISS", "HIT"), \
        ("one first tag did not share a slot", h1, h2)
    assert us1 == us2, (us1, us2)
    bodies = {us1}
    for lang in ("en-GB,en;q=0.9", "en"):
        _, body, h = _ok(ng.port, p, {"Accept-Language": lang})
        assert h.get("x-ct-status") == "MISS" and body not in bodies, \
            (f"{lang!r} was served another tag's variant", h, body)
        bodies.add(body)
    assert origin.hits_for("/langtag?v=al") - base == 3, \
        origin.hits_for("/langtag?v=al") - base


def _check_language_leads(origin: Origin, prefix: str, name: str, get,
                          leads: tuple[str, ...]) -> None:
    """C1: `get(uri, lang)` returns the body (no header when lang is None). With
    one of `leads` in front of the value, two languages and a request without
    the header get three variants, and a language shares the slot of its plain
    form. The origin ignores these bytes, so it answers in the real language."""
    for lead in leads:
        path = f"/{name}-{ord(lead)}?v=al"
        uri = prefix + path
        base = origin.hits_for(path)
        pt = get(uri, lead + "pt-BR")
        de = get(uri, lead + "de-DE")
        none = get(uri, None)
        assert len({pt, de, none}) == 3, \
            (f"{lead!r} in front merged two variants", pt, de, none)
        for lang, stored in (("pt-BR", pt), (lead + "de-DE", de), (None, none)):
            assert get(uri, lang) == stored, (lead, lang, "is not in its slot")
        assert origin.hits_for(path) - base == 3, \
            (lead, origin.hits_for(path) - base)


def test_auto_vary_language_leading_bytes(ng: Nginx, origin: Origin) -> None:
    """C1: nginx strips only spaces in front of an HTTP/1 header value, so a
    leading tab or comma reaches the module. It must not hide the tag."""
    def get(uri: str, lang: str | None) -> str:
        status, body, _ = fetch(ng.port, uri,
                                {} if lang is None else {"Accept-Language": lang})
        assert status == 200, (uri, lang, status)
        return body

    _check_language_leads(origin, "/av", "langlead", get, ("\t", ","))


def test_auto_vary_language_leading_bytes_h2(ng: Nginx, origin: Origin) -> None:
    """C1: over HTTP/2 nginx strips nothing, so a leading space arrives too."""
    node = AbortNode(ng, "c1-lang-h2", "", "30s")
    node.require_http2()

    def get(uri: str, lang: str | None) -> bytes:
        fields = [(":method", "GET"), (":scheme", "http"),
                  (":authority", "localhost"), (":path", uri)]
        if lang is not None:
            fields.append(("accept-language", lang))
        conn = H2Conn(node.h2_port)
        try:
            conn.request(1, tuple(fields))
            stream = conn.wait(1, HTTP_TIMEOUT)
        finally:
            conn.close()
        assert stream.status == 200 and stream.ended and stream.rst is None \
            and stream.body, (uri, lang, stream)
        return stream.body

    try:
        node.start()
        _check_language_leads(origin, "/ab", "langlead-h2", get, (" ", "\t", ","))
    finally:
        node.stop()
        # stop() judges the master's exit status only; a worker's sanitizer
        # report is found in this node's own logs.
        node.assert_clean_logs()


def test_auto_vary_language_absent_splits_from_class(ng: Nginx,
                                                       origin: Origin) -> None:
    """S7: an absent Accept-Language header folds to its OWN empty class "" --
    it must still split from a present `en` header, not collide with it (the
    empty class is skip-shaped but must NOT be skipped: skipping the axis
    would collide a present-but-empty header with an absent one)."""
    base = origin.hits_for("/langabsent?v=al")
    p = "/av/langabsent?v=al"
    s1, absent1, _h1 = _ok(ng.port, p)  # no Accept-Language header at all
    s2, absent2, _h2 = _ok(ng.port, p)
    s3, en1, _h3 = _ok(ng.port, p, {"Accept-Language": "en-US,en;q=0.9"})
    assert s1 == 200 and s2 == 200 and s3 == 200, (s1, s2, s3)
    assert absent1 == absent2, ("absent header should share its own slot",
                                 absent1, absent2)
    assert absent1 != en1, ("absent Accept-Language shared a slot with 'en'",
                             absent1, en1)
    assert origin.hits_for("/langabsent?v=al") - base == 2, origin.hits_for("/langabsent?v=al") - base
    # C1: an empty header is the same empty class; a long tag is not.
    _, empty, h4 = _ok(ng.port, p, {"Accept-Language": ""})
    assert h4.get("x-ct-status") == "HIT" and empty == absent1, (h4, empty)
    _, big, h5 = _ok(ng.port, p, {"Accept-Language": "x" * 36})
    assert h5.get("x-ct-status") == "MISS" and big not in (absent1, en1), \
        ("a long tag shared a slot", h5, big)


def test_auto_vary_origin(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: Origin` splits by the raw Origin header value.
    ORIGIN is a CORS security boundary and is NEVER class-folded (S7 touches
    LANG only) -- two distinct Origins must still split into distinct slots."""
    base = origin.hits_for("/org?v=or")
    p = "/av/org?v=or"
    _, a1, _ = fetch(ng.port, p, {"Origin": "https://a.example"})
    _, a2, _ = fetch(ng.port, p, {"Origin": "https://a.example"})
    _, c1, _ = fetch(ng.port, p, {"Origin": "https://b.example"})
    assert a1 == a2, (a1, a2)
    assert a1 != c1, ("two Origins shared a slot", a1, c1)
    assert origin.hits_for("/org?v=or") - base == 2, origin.hits_for("/org?v=or") - base


def test_auto_vary_origin_not_class_folded(ng: Nginx, origin: Origin) -> None:
    """S7 regression guard: ORIGIN must stay RAW and is NEVER class-folded like
    LANG. The first pair of origins shares the 8-byte prefix "https://" and the
    label "a" up to a '-', which is what the `primary` language fold keeps
    (NGX_HTTP_CACHE_TURBO_LANG_PRIMARY_MAX). The second pair differs
    only after 43 bytes, so cutting a long value would merge it. Every origin
    must get its own slot. If a fold were used for ORIGIN, one origin's CORS
    headers would be served to another -- a real security bug, not just a
    cache-efficiency regression."""
    base = origin.hits_for("/orgnofold?v=or")
    p = "/av/orgnofold?v=or"
    o1 = "https://a-one.example"
    o2 = "https://a-two.example"
    s1, b1, _h1 = fetch(ng.port, p, {"Origin": o1})
    s2, b2, _h2 = fetch(ng.port, p, {"Origin": o1})
    s3, b3, _h3 = fetch(ng.port, p, {"Origin": o2})
    long = [fetch(ng.port, p, {"Origin": f"https://{'tenant-' * 5}{n}.example"})
            for n in ("one", "two")]
    assert s1 == 200 and s2 == 200 and s3 == 200, (s1, s2, s3)
    assert [x[0] for x in long] == [200, 200], long
    assert b1 == b2, ("same Origin should share a slot", b1, b2)
    assert b1 != b3, (
        ("ORIGIN got class-folded -- two distinct origins sharing an 8-byte "
         "prefix collapsed onto one slot; this is a CORS cross-origin leak"),
        b1, b3)
    assert long[0][1] != long[1][1], (
        "two long origins collapsed onto one slot", long)
    assert origin.hits_for("/orgnofold?v=or") - base == 4, (
        ("ORIGIN must stay raw: four distinct origins => four origin hits, "
         "not one folded class"), origin.hits_for("/orgnofold?v=or") - base)


def test_auto_vary_star_uncacheable(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: *` is uncacheable -> every request hits origin."""
    base = origin.hits_for("/star?v=star")
    p = "/av/star?v=star"
    _, b1, _ = fetch(ng.port, p)
    _, b2, _ = fetch(ng.port, p)
    assert b1 != b2, ("Vary: * was cached", b1, b2)
    assert origin.hits_for("/star?v=star") - base == 2, origin.hits_for("/star?v=star") - base


def test_auto_vary_cookie_uncacheable(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: Cookie` is refused (per-user) -> not cached."""
    base = origin.hits_for("/ck?v=ck")
    p = "/av/ck?v=ck"
    _, b1, _ = fetch(ng.port, p)
    _, b2, _ = fetch(ng.port, p)
    assert b1 != b2, ("Vary: Cookie was cached", b1, b2)
    assert origin.hits_for("/ck?v=ck") - base == 2, origin.hits_for("/ck?v=ck") - base


def test_auto_vary_mixed_refused_wins(ng: Nginx, origin: Origin) -> None:
    """v11 auto-Vary: `Vary: Accept-Encoding, Cookie` -> the refused Cookie axis
    wins over the safe encoding axis, so the response is not cached at all."""
    base = origin.hits_for("/mix?v=mix")
    p = "/av/mix?v=mix"
    _, b1, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})
    _, b2, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})
    assert b1 != b2, ("mixed safe+refused Vary was cached", b1, b2)
    assert origin.hits_for("/mix?v=mix") - base == 2, origin.hits_for("/mix?v=mix") - base


def test_auto_vary_off_ignores_vary(ng: Nginx, origin: Origin) -> None:
    """S231-VARY: `cache_turbo_auto_vary off;` (explicit, no longer the shipped
    default -- see test_auto_vary_shipped_default_* below) still ignores the
    response Vary header, so two different Accept-Encodings collapse onto one
    slot (back-compat for an operator who opts back out)."""
    base = origin.hits
    p = "/avoff/enc?v=ae"
    _, b1, _ = fetch(ng.port, p, {"Accept-Encoding": "gzip"})
    _, b2, _ = fetch(ng.port, p, {"Accept-Encoding": "br"})
    assert b1 == b2, ("auto_vary off still split by Vary", b1, b2)
    assert origin.hits - base == 1, origin.hits - base


def test_auto_vary_l1_only_warm_marker_stays_hit(ng: Nginx, origin: Origin) -> None:
    """CT-HOSTILE-ARGS10000-HIT2-EXPIRED: on an L1-only location (/avnolock/,
    no L2 backend, cache_turbo_lock off, default
    cache_turbo_vary_marker_revalidate 2s) a warm auto-Vary
    entry well inside cache_turbo_valid must stay a HIT once its marker is
    older than the revalidation window. There is no L2 generation to
    revalidate against; arming the revalidation anyway skipped the fresh L1
    serve arm and refetched from origin as EXPIRED."""
    path = "/c490warm?v=or"
    p = "/avnolock" + path
    hdr = {"Origin": "https://a.example"}
    base = origin.hits_for(path)
    _, b1, h1 = fetch(ng.port, p, hdr)
    _, b2, h2 = fetch(ng.port, p, hdr)
    assert h1.get("x-ct-status") == "MISS", h1.get("x-ct-status")
    assert h2.get("x-ct-status") == "HIT" and b1 == b2, (h2, b1, b2)
    # Past the 2s marker window on ngx_time()'s whole-second clock, far
    # inside the 30s cache_turbo_valid.
    time.sleep(3.2)
    _, b3, h3 = fetch(ng.port, p, hdr)
    assert h3.get("x-ct-status") == "HIT", (
        "warm auto-Vary entry demoted after the marker revalidation window "
        f"with no L2 backend: X-CT-Status={h3.get('x-ct-status')!r}")
    assert b3 == b1, (b1, b3)
    assert origin.hits_for(path) - base == 1, origin.hits_for(path) - base


def test_auto_vary_shipped_default_splits_encoding(ng: Nginx, origin: Origin) -> None:
    """S231-VARY: `/avdefault/` sets NO cache_turbo_auto_vary directive at all
    -- proves the compiled-in merge default is 1, not just that `on;` works
    when written out. A safe axis must still split, exactly like the
    explicit-`on;` /av/ location does.

    P1-1: uses Origin (v=or), not Accept-Encoding -- the encoding axis now
    collapses for an unencoded body (see
    test_auto_vary_encoding_collapses_when_body_unencoded), so it can no
    longer prove "a safe axis splits" on its own; Origin exercises the same
    clcf->auto_vary merge-default code path this test targets."""
    base = origin.hits
    p = "/avdefault/enc?v=or"
    _, b1, _ = fetch(ng.port, p, {"Origin": "https://a.example"})
    _, b2, _ = fetch(ng.port, p, {"Origin": "https://a.example"})
    assert b1 == b2, (b1, b2)
    _, b3, _ = fetch(ng.port, p, {"Origin": "https://b.example"})
    assert b1 != b3, ("shipped default: two Origins shared a slot", b1, b3)
    assert origin.hits - base == 2, origin.hits - base


def test_auto_vary_shipped_default_cookie_refused(ng: Nginx, origin: Origin) -> None:
    """S231-VARY: with NO cache_turbo_auto_vary directive, `Vary: Cookie` must
    still be refused (the veto at ~:7918 only fires when clcf->auto_vary is
    true). This is the privacy defect the shipped-default flip closes: while
    the default was off, this veto was dead code on the stale-serve path.

    Two DIFFERENT cookies, so this asserts the per-user case the veto exists
    for and not merely "the second request missed": if the response were ever
    stored under the Vary-blind base key, user b would be served user a's body.
    The veto keys on the RESPONSE's Vary header, so the cookie values only have
    to differ -- they are what makes a wrong-serve observable."""
    base = origin.hits
    p = "/avdefault/ck?v=ck"
    _, b1, _ = fetch(ng.port, p, headers={"Cookie": "ct_user=a"})
    _, b2, _ = fetch(ng.port, p, headers={"Cookie": "ct_user=b"})
    assert b1 != b2, ("shipped default: Vary: Cookie was cached", b1, b2)
    assert origin.hits - base == 2, origin.hits - base


def test_preset_window_differs(ng: Nginx, origin: Origin) -> None:
    """v3-2: a preset sets the stale-window multiplier. With cache_turbo_valid
    pinned to 1s on both locations, the only difference is the preset: the
    conservative band (x2) makes the entry serveable for 2s, the aggressive band
    (x8) for 8s. At t=3s the conservative copy is hard-expired (a MISS, re-fetch)
    while the aggressive copy is still serveable as stale. This asserts the
    PRESET'S effect, not its stored value, and proves the band reaches the
    runtime stale math (stale_mult threaded through shm_store)."""
    fetch(ng.port, "/pc/win")                          # prime conservative
    # H3c: the aggressive band is min_uses=2, so the FIRST request to a cold key
    # under /pa/ is gated to the origin without storing. Prime twice -- the
    # second request is the one that actually stores the entry whose stale
    # window this test measures. (Conservative is min_uses=1, one prime is
    # enough.) Without this the aggressive arm has nothing cached at t=3s and
    # the STALE assertion below fails for a reason unrelated to stale_mult.
    fetch(ng.port, "/pa/win")                          # aggressive: gated miss
    fetch(ng.port, "/pa/win")                          # aggressive: stores
    time.sleep(2.3)                                     # cons expired (2s + 0.3), aggr stale

    # conservative: past stale_until -> a true MISS (no X-Cache, hits origin)
    sc, _, hc = fetch(ng.port, "/pc/win")
    assert sc == 200, f"conservative re-read status {sc}"
    assert "x-cache" not in hc, \
        ("conservative (stale_mult=2) should hard-expire by t=3s and MISS, "
         f"got X-Cache={hc.get('x-cache')}")

    # aggressive: still within its 8s window. Burst so single-flight forces the
    # losers to serve stale (the lone dice-winner may regenerate); at least one
    # STALE proves the entry is still serveable, i.e. the wider band took effect.
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: fetch(ng.port, "/pa/win"), range(16)))
    assert {r[0] for r in results} == {200}, \
        f"aggressive stale burst returned {set(r[0] for r in results)}"
    assert any(h.get("x-cache") == "STALE" for _, _, h in results), \
        ("aggressive (stale_mult=8) should still serve STALE at t=3s; "
         "got " + repr(sorted(str(h.get('x-cache')) for _, _, h in results)))
    drain_origin(origin)       # v8: settle async bg refreshes before the next test


def test_stale_mult_directive_beats_preset(ng: Nginx, origin: Origin) -> None:
    """H5: an explicit cache_turbo_stale_mult overrides the resolved preset's
    band multiplier, the same way cache_turbo_valid/_beta/_lock_ttl already do.

    /psm/ carries `cache_turbo_preset aggressive` (band stale_mult=8) plus
    `cache_turbo_stale_mult 1`. The paired assertion is what makes this
    load-bearing: /pa/ is the SAME preset and the SAME 1s fresh TTL and is
    still serveable as STALE at t=3s, so if the directive were ignored /psm/
    would behave identically. It must instead hard-expire and MISS -- proving
    the raw value reached the runtime stale math and beat the band, not merely
    that some window exists."""
    # H3c: both locations resolve the aggressive band, whose min_uses is 2, so
    # the first request to each cold key is gated to the origin without storing.
    # Prime twice -- the second request is the one that stores the entry whose
    # stale window this test measures. This is admission, orthogonal to the
    # stale_mult precedence under test.
    fetch(ng.port, "/psm/win")                         # gated miss
    fetch(ng.port, "/psm/win")                         # prime (stores)
    fetch(ng.port, "/pa/win2")                         # gated miss
    fetch(ng.port, "/pa/win2")                         # control prime (stores)
    time.sleep(1.3)                                    # psm expired (1s + 0.3), pa still stale

    # directive wins: stale_mult=1 -> stale_until == fresh_until -> hard MISS
    s, _, h = fetch(ng.port, "/psm/win")
    assert s == 200, f"stale_mult=1 re-read status {s}"
    assert "x-cache" not in h, \
        ("explicit cache_turbo_stale_mult 1 should hard-expire at 1s and MISS, "
         f"got X-Cache={h.get('x-cache')} -- the directive lost to the "
         "aggressive band (stale_mult=8), i.e. the raw/effective split is "
         "not wired")

    # control: same preset, no directive -> the band's 8s window still applies,
    # so the difference above is attributable to the directive alone.
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: fetch(ng.port, "/pa/win2"), range(16)))
    assert any(h.get("x-cache") == "STALE" for _, _, h in results), \
        ("control /pa/ (aggressive band, no directive) should still serve "
         "STALE at t=3s; got "
         + repr(sorted(str(h.get('x-cache')) for _, _, h in results)))
    drain_origin(origin)


def test_stale_mult_rejects_out_of_range(ng: Nginx) -> None:
    """H5: cache_turbo_stale_mult is range-checked at config time.

    `0` is the arm that matters: ngx_http_cache_turbo_stale_ttl() coerces a
    non-positive multiplier back to the BALANCED default of 4, so accepting a
    literal 0 would silently give the operator a 4x stale window instead of the
    "no stale window" they asked for. Rejecting it at parse is what keeps the
    directive honest. The boundaries 1 and 8 must still be accepted, so an
    off-by-one range check fails here rather than passing unnoticed."""
    anchor = "cache_turbo_stale_mult  1;"
    assert anchor in nginx_config(
        ng.root, ng.port, ng.module, ng.origin_port, 1, ng.redis_port,
        ng.redis_auth_port, ng.redis_password, ng.redis_tls_port,
        ng.redis_tls_ca, ng.memcached_port), \
        f"test fixture missing anchor {anchor!r}"

    # in-range-check arm: parses fine as a number, refused by the bounds
    for bad in ("0", "9"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_stale_mult  {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_stale_mult {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "out of range" in r.stdout, \
            f"missing/odd range diagnostic for {bad}:\n{r.stdout}"

    # parse arm: ngx_atoi has no sign handling, so a negative never reaches the
    # bounds check and surfaces as "bad value" -- still rejected, different
    # diagnostic. Pinned so the two paths can't be collapsed by a later editor.
    for bad in ("-1", "abc"):
        r = _config_test_result(
            ng, lambda c, b=bad: c.replace(
                anchor, f"cache_turbo_stale_mult  {b};", 1))
        assert r.returncode != 0, \
            f"cache_turbo_stale_mult {bad} was accepted by nginx -t:\n{r.stdout}"
        assert "bad value" in r.stdout, \
            f"missing/odd bad-value diagnostic for {bad}:\n{r.stdout}"

    # both boundaries stay legal
    # good="1" is the lower boundary, already present in the fixture at the anchor,
    # so it's a positive control asserting the pristine config with default lower
    # boundary is accepted (not mutating anything). good="8" is a real upper-bound
    # mutation. The guard caught this vacuous arm; see #340.
    for good in ("1", "8"):
        r = _config_test_result(
            ng, lambda c, g=good: c.replace(
                anchor, f"cache_turbo_stale_mult  {g};", 1),
            expect_unchanged=(good == "1"))
        assert r.returncode == 0, \
            f"cache_turbo_stale_mult {good} (a legal boundary) was rejected:\n{r.stdout}"


def _conf_check(ng: Nginx, body: str, http: str = "",
                size: str = "2m") -> subprocess.CompletedProcess[str]:
    """nginx -t on a small config: `body` is the server block's content."""
    root = ng.root.parent / "confck"
    (root / "conf").mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    load = f"load_module {ng.module};\n" if ng.module else ""
    conf = root / "conf" / "nginx.conf"
    conf.write_text(
        f"{load}pid {root}/nginx.pid;\n"
        f"error_log {root}/logs/error.log notice;\nevents {{}}\n"
        f"http {{\n  access_log off;\n"
        f"  cache_turbo_zone name=ck {size};\n{http}"
        f"  server {{ listen 127.0.0.1:{ng.port};\n{body}\n  }}\n}}\n",
        encoding="ascii")
    return subprocess.run(ng.runner + [str(ng.binary), "-p", str(root),
                                       "-c", str(conf), "-t"],
                          text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=20, check=False,
                          env=config_check_env())


def test_conf_setting_checks(ng: Nginx) -> None:
    """Settings that cannot work are refused or warned at nginx -t, and the
    working forms next to them load without a warning."""
    def loc(line: str) -> str:
        return f"location / {{ cache_turbo ck; {line} return 204; }}"

    def check(line: str, rc: int, say: str | None) -> str:
        r = _conf_check(ng, loc(line))
        assert (r.returncode == 0) == (rc == 0), f"{line}: {r.stdout}"
        if say is None:
            assert "[warn]" not in r.stdout, f"{line}: {r.stdout}"
        else:
            level = "[warn]" if rc == 0 else "[emerg]"
            assert any(level in ln and say in ln
                       for ln in r.stdout.splitlines()), f"{line}: {r.stdout}"
        return r.stdout

    never = "can never match"
    check("cache_turbo_key_cookie currency;", 0, None)
    check("cache_turbo_key_cookie currency=;", 1, never)
    check('cache_turbo_key_cookie "a;b";', 1, never)
    check('cache_turbo_key_cookie " a";', 1, never)
    check('cache_turbo_key_cookie "a[0]";', 0, "not a valid cookie name")

    no_auth = "user name without a password"
    check("cache_turbo_redis redis://:hunter2@127.0.0.1:1;", 0, None)
    check("cache_turbo_redis redis://u:hunter2@127.0.0.1:1;", 0, None)
    check("cache_turbo_redis redis://hunter2@127.0.0.1:1 password=x;",
          0, None)
    out = check("cache_turbo_redis redis://hunter2@127.0.0.1:1;", 0, no_auth)
    assert "hunter2" not in out, f"password printed: {out}"
    for dsn in ("redis://:ab@hunter2@127.0.0.1:1",
                "redis://u:ab@hunter2@127.0.0.1:1"):
        check(f"cache_turbo_redis {dsn};", 0, None)
    out = check("cache_turbo_redis redis:/:hunter2@127.0.0.1;", 1,
                "invalid host")
    assert "hunter2" not in out, f"password printed: {out}"

    check("cache_turbo_lock_timeout 1s;", 0, None)
    check("cache_turbo_lock_timeout 0;", 0, "goes to the backend")

    for name, good, far in (("cache_turbo_min_uses_window", "1h", "2d"),
                            ("cache_turbo_l2_negative_ttl", "1m", "1h"),
                            ("cache_turbo_vary_marker_revalidate", "1m",
                             "1h")):
        check(f"{name} {good};", 0, None)
        check(f"{name} 60;", 0, None)
        check(f"{name} 0;", 0, None)
        check(f"{name} {far};", 1, "out of range")
        check(f"{name} 5ms;", 1, "bad value")
        check(f"{name} -1;", 1, "bad value")

    check("cache_turbo_beta 1;", 0, "below the accepted range")
    check("cache_turbo_beta 1000000000;", 0, None)
    check("cache_turbo_beta 0;", 0, "does not turn early refresh off")
    check("cache_turbo_beta 1000000001;", 0, "too large")
    check("cache_turbo_beta 100000000000000;", 0, "too large")

    check("cache_turbo_vary_ignore Accept X-Foo;", 0, None)
    for bad in ('Accept,X-Foo', '"Accept X-Foo"', '""'):
        check(f"cache_turbo_vary_ignore {bad};", 1, never)
    check("cache_turbo_normalize_strip sid;", 0, None)
    check('cache_turbo_normalize_strip "";', 0, "drops every query argument")

    check("location /o { cache_turbo off; }", 0, None)
    check("location /o { cache_turbo off junk; }", 0, '"junk" is ignored')

    r = _conf_check(ng, loc(""), size="1k")
    least = f"the minimum is {8 * os.sysconf('SC_PAGE_SIZE')} bytes"
    assert r.returncode != 0 and least in r.stdout, r.stdout

    # a server block behind "location /" serves nothing itself
    diverge = "diverges from another location"
    r = _conf_check(ng, "cache_turbo ck;\n"
                        "location / { cache_turbo_breaker_open 7s; }")
    assert r.returncode == 0 and diverge not in r.stdout, r.stdout
    for body in ("cache_turbo ck;\n"
                 "location / { cache_turbo_breaker_open 7s; }\n"
                 "location /b { cache_turbo_breaker_open 9s; }",
                 "cache_turbo ck;\n"
                 "location /b { cache_turbo_breaker_open 9s; }"):
        r = _conf_check(ng, body)
        assert r.returncode == 0 and diverge in r.stdout, r.stdout


def test_preset_micro_default_ttl(ng: Nginx, origin: Origin) -> None:
    """micro preset: with NO explicit cache_turbo_valid the band's own 1s fresh
    TTL takes effect (stale_mult=2 -> entry hard-expires at ~2s). By t=3s the
    entry is gone and the read MISSes; a >=30s default (any other preset's band)
    would still HIT/STALE at t=3s, so that hard-expire is what proves micro's 1s
    default-valid band reaches the runtime freshness math without an explicit
    knob -- it is a deterministic post-deadline read, not a race.

    TEST-MICROTTL-ORACLE (2026-08-23): the ORIGINAL assertion here additionally
    required the immediate re-read (t~0) to land inside the 1s fresh window and
    come back exactly HIT. That is a wall-clock contract the module never
    promised: two live HTTP round trips plus nginx's own request handling can
    exceed 1s under ASan multi-worker load, and the immediate read then lands
    just past the fresh boundary and reads STALE instead of HIT -- observed on
    PR #272 (2b75442) and PR #413's ASan single-process run. The re-read below
    only needs to prove the entry was actually STORED (distinguishing this from
    a storage failure, which the hard-expire check alone cannot do -- both a
    correctly-stored 1s entry raced past freshness and a never-stored entry
    would otherwise look identical at t=3s); it accepts HIT or STALE, either of
    which proves storage happened, and leaves the fresh-vs-stale distinction to
    the deterministic t=3s check below. The plain "store then immediate fresh
    HIT" property (with real margin) is already covered by test_miss_then_hit
    at a >=30s band."""
    sc, _, hc = fetch(ng.port, "/pm/win")              # prime (MISS, no X-Cache)
    assert sc == 200 and "x-cache" not in hc, \
        f"micro prime should be a MISS, got {sc} X-Cache={hc.get('x-cache')}"

    sc, _, hc = fetch(ng.port, "/pm/win")              # immediate -> stored
    assert sc == 200 and hc.get("x-cache") in ("HIT", "STALE"), \
        ("micro re-read should be served from cache (HIT while fresh, or STALE "
         "if the round trip raced past the 1s window under a slow sanitizer "
         f"build), got {sc} X-Cache={hc.get('x-cache')}")

    time.sleep(2.3)                                     # past fresh+stale (2s + 0.3)
    sc, _, hc = fetch(ng.port, "/pm/win")
    assert sc == 200, f"micro re-read status {sc}"
    assert "x-cache" not in hc, \
        ("micro (default valid 1s, stale_mult=2) should hard-expire by t=3s and "
         f"MISS; a >=30s default would still HIT. Got X-Cache={hc.get('x-cache')}")
    drain_origin(origin)       # settle any async bg refresh before the next test


def test_conf_off_and_repeats(ng: Nginx) -> None:
    """"off" alone switches a setting off and is not mixed with values; a
    single-value directive given twice is refused; lists still add."""
    def check(lines: str, rc: int, say: str | None = None) -> None:
        r = _conf_check(
            ng, f"location / {{ cache_turbo ck; {lines} return 204; }}")
        assert (r.returncode == 0) == (rc == 0), f"{lines}: {r.stdout}"
        if say is None:
            assert "[warn]" not in r.stdout, f"{lines}: {r.stdout}"
        else:
            level = "[warn]" if rc == 0 else "[emerg]"
            assert any(level in ln and say in ln
                       for ln in r.stdout.splitlines()), f"{lines}: {r.stdout}"

    mixed = "cannot be combined"
    twice = "is duplicate"
    for name in ("key_cookie", "normalize_strip", "vary_ignore"):
        d = f"cache_turbo_{name}"
        check(f"{d} off;", 0)
        check(f"{d} a; {d} b;", 0)
        check(f"{d} Off a;", 0)      # "Off" is a name, not the switch
        for bad in (f"{d} off a;", f"{d} a off;", f"{d} off off;",
                    f"{d} a; {d} off;", f"{d} off; {d} a;"):
            check(bad, 1, mixed)
        check(f"{d} off; {d} off;", 1, twice)

    d = "cache_turbo_require_header"
    check(f"{d} off;", 0)
    for bad in (f"{d} off; {d} off;", f"{d} off; {d} X-A;",
                f"{d} X-A; {d} off;", f"{d} X-A; {d} X-A;"):
        check(bad, 1, twice)

    d = "cache_turbo_redis"
    check(f"{d} off;", 0)
    check(f"{d} off; cache_turbo_memcached 127.0.0.1:1;", 0)
    check(f"cache_turbo_memcached 127.0.0.1:1; {d} off;", 0)
    check(f"{d} off prefix=x:;", 1, mixed)
    for bad in (f"{d} off; {d} off;", f"{d} off; {d} 127.0.0.1:1;",
                f"{d} 127.0.0.1:1; {d} off;"):
        check(bad, 1, twice)

    for bad in ("cache_turbo ck;", "cache_turbo off;",
                "cache_turbo_key $uri; cache_turbo_key $uri;",
                "cache_turbo_tag a; cache_turbo_tag b;",
                "cache_turbo_preset micro; cache_turbo_preset micro;",
                "cache_turbo_normalize_vary encoding; "
                "cache_turbo_normalize_vary device;",
                "cache_turbo_valid 10s; cache_turbo_valid 20s;"):
        check(bad, 1, twice)
    check("cache_turbo_valid 200 10s; cache_turbo_valid 404 5s; "
          "cache_turbo_valid 20s;", 0)
    check("cache_turbo_admin ck; cache_turbo_admin ck;", 1, twice)

    low = "accepted range 10..1000000000"
    check("cache_turbo_beta 1;", 0, low)
    check("cache_turbo_beta 9;", 0, low)
    check("cache_turbo_beta 10;", 0)


def test_nested_off_require_header(ng: Nginx) -> None:
    """The nested block stores without the parent's opt-in header."""
    for path, want in (("/gql/noff", "MISS"), ("/gql/off/x", "HIT")):
        fetch(ng.port, path)
        _, _, h = fetch(ng.port, path)
        assert h.get("x-ct-status") == want, f"{path}: {h}"


def test_nested_off_key_cookie(ng: Nginx) -> None:
    """With the list off two cookie values share one entry; a nested block
    that names nothing still keys on the parent's cookie."""
    for path, shared in (("/kc/off/n", True), ("/kc/keep/n", False),
                         ("/kc/noff", False)):
        _, b1, _ = fetch(ng.port, path, headers={"Cookie": "seg=a"})
        _, b2, _ = fetch(ng.port, path, headers={"Cookie": "seg=b"})
        assert (b1 == b2) == shared, f"{path}: {b1!r} {b2!r}"
    # "off" is the switch here, not a cookie name
    _, b1, _ = fetch(ng.port, "/kc/off/m", headers={"Cookie": "off=a"})
    _, b2, _ = fetch(ng.port, "/kc/off/m", headers={"Cookie": "off=b"})
    assert b1 == b2, f"a cookie named off keys the page: {b1!r} {b2!r}"


def test_nested_off_normalize_strip(ng: Nginx) -> None:
    """With the extra list off, "xtra" stays in the key."""
    for path, shared in (("/nsx/n", True), ("/nsx/off/n", False)):
        _, b1, _ = fetch(ng.port, path + "?xtra=1")
        _, b2, _ = fetch(ng.port, path + "?xtra=2")
        assert (b1 == b2) == shared, f"{path}: {b1!r} {b2!r}"
    # "off" is the switch here, not an argument name
    _, b1, _ = fetch(ng.port, "/nsx/off/m?off=1")
    _, b2, _ = fetch(ng.port, "/nsx/off/m?off=2")
    assert b1 != b2, f"an argument named off is stripped: {b1!r} {b2!r}"


def test_nested_off_vary_ignore(ng: Nginx) -> None:
    """With the list off, "Vary: Accept" refuses the store again."""
    for path, shared in (("/avi/noff?v=acc", True),
                         ("/avi/off/n?v=acc", False)):
        _, b1, _ = fetch(ng.port, path)
        _, b2, _ = fetch(ng.port, path)
        assert (b1 == b2) == shared, f"{path}: {b1!r} {b2!r}"


def test_nested_off_redis(ng: Nginx, redis: RedisServer) -> None:
    """The nested block writes nothing to the parent's Redis."""
    kept, off = l2_key("/l2off/on"), l2_key("/l2off/off/x")
    redis.cli("DEL", kept, off)
    fetch(ng.port, "/l2off/off/x")
    fetch(ng.port, "/l2off/on")
    assert wait_for(lambda: redis.cli("EXISTS", kept) == "1"), "no L2 write"
    # The writes do not wait for each other: give a late one a second to show.
    assert not wait_for(lambda: redis.cli("EXISTS", off) == "1", timeout=1.0), (
        "nested block wrote to L2")
    assert redis.cli("EXISTS", off) == "0", "no answer from Redis"
    _, _, h = fetch(ng.port, "/l2off/off/x")
    assert h.get("x-cache") == "HIT", f"L1 only block lost its L1: {h}"


def test_nested_redis_off_keeps_memcached(ng: Nginx, origin: Origin) -> None:
    """"cache_turbo_redis off" leaves an inherited memcached backend."""
    if ng.memcached_port is None:
        print("nested redis off: SKIPPED (no memcached)")
        return
    key = l2_key("/mc/noredis/x", "mc:")

    def stored() -> bool:
        with socket.create_connection(("127.0.0.1", ng.memcached_port),
                                      timeout=2) as c:
            c.sendall(f"get {key}\r\n".encode())
            with c.makefile("rb") as reply:
                return reply.readline(256).startswith(b"VALUE ")

    fetch(ng.port, "/mc/noredis/x")
    assert wait_for(stored), "inherited memcached was not written"


def test_invalid_preset_name(ng: Nginx) -> None:
    """v3-2: an unknown cache_turbo_preset value is rejected at config time
    (nginx -t fails) with a clear message, not silently ignored."""
    bad = ng.root.parent / "bad-preset"
    (bad / "conf").mkdir(parents=True, exist_ok=True)
    (bad / "logs").mkdir(parents=True, exist_ok=True)
    cfg = nginx_config(bad, ng.port, ng.module, ng.origin_port, 1)
    cfg = cfg.replace("cache_turbo_preset   conservative;",
                      "cache_turbo_preset   bogus;")
    (bad / "conf" / "nginx.conf").write_text(cfg, encoding="ascii")
    cmd = ng.runner + [str(ng.binary), "-p", str(bad),
                       "-c", str(bad / "conf" / "nginx.conf"), "-t"]
    r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=20,
                       env=config_check_env())
    assert r.returncode != 0, \
        f"invalid preset 'bogus' was accepted by nginx -t:\n{r.stdout}"
    assert "invalid cache_turbo_preset" in r.stdout, \
        f"missing/odd diagnostic for bad preset:\n{r.stdout}"


# --------------------------------------------------------------------------- #
# Live autotune within preset bands (v4-3)
# --------------------------------------------------------------------------- #

def _fire_misses(ng: Nginx, prefix: str, n: int) -> None:
    """Fire n distinct-key GETs concurrently so a window fills fast. Re-calling
    with the same prefix re-reads the same keys (refreshes, not misses)."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as ex:
        list(ex.map(lambda i: fetch(ng.port, f"{prefix}{i}"), range(n)))


# A forced recompute (admin POST ?action=autotune&value=1) windows over
# everything since the last recompute and returns the stats incl. the fresh
# verdict. The autotune locations use a huge interval so the throttled
# per-request recompute fires only on the seed (snapshotting ~0) and never
# splits the measured window — the force does the real measurement, making
# these tests independent of wall-clock timing.

def _autotune_force(ng: Nginx, admin: str) -> dict:
    import json
    s, b, _ = fetch(ng.port, f"{admin}?action=autotune&value=1",
                    method="POST")
    assert s == 200, f"{admin}?action=autotune&value=1 status {s}"
    return json.loads(b)


def test_autotune_force_requires_post_action(ng: Nginx, origin: Origin) -> None:
    """ADMIN-AUTOTUNE-SAFE-METHOD: GET/HEAD on the stats endpoint stay read-only
    even if they carry the legacy ?autotune=1 query; only POST with the exact
    action=value pair may force a recompute."""
    import json

    origin.delay = 0.04
    try:
        fetch(ng.port, "/ats/safe-seed")
        _fire_misses(ng, "/ats/safe-k", 110)

        s_get, b_get, _ = fetch(ng.port, "/_cache_ats?autotune=1")
        assert s_get == 200, f"safe GET status {s_get}"
        st_get = json.loads(b_get)
        assert st_get["autotuned_beta"] == 0, \
            f"GET stats must stay read-only even with ?autotune=1: {st_get}"

        s_head, _, h_head = fetch(ng.port, "/_cache_ats?autotune=1",
                                  method="HEAD")
        assert s_head == 200, f"safe HEAD status {s_head}"
        assert "application/json" in h_head.get("content-type", ""), h_head

        s_plain, b_plain, _ = fetch(ng.port, "/_cache_ats")
        assert s_plain == 200, f"plain stats status {s_plain}"
        st_plain = json.loads(b_plain)
        assert st_plain["autotuned_beta"] == 0, \
            f"HEAD stats must stay read-only: {st_plain}"

        st_post = _autotune_force(ng, "/_cache_ats")
        assert st_post["autotuned_beta"] > 0, \
            f"POST force did not publish a verdict: {st_post}"
    finally:
        origin.reset_delay()
        drain_origin(origin)


def test_autotune_raises_beta_within_band(ng: Nginx, origin: Origin) -> None:
    """A window of slow misses makes the zone autotune its beta UP from the live
    miss-cost (beta = cost_ms/20, ×1000). The verdict is published per-zone (admin
    autotuned_beta) and re-clamped to each location's preset band ($cache_turbo_beta):
    balanced /at/ [500,2000] shows the verdict, conservative /atc/ [500,1000] shows
    it capped at its band max and strictly lower."""
    origin.delay = 0.04          # ~40ms regen -> target beta ~ 40*1000/20 = 2000
    try:
        fetch(ng.port, "/at/seed")               # first request snapshots ~0
        _fire_misses(ng, "/at/k", 110)           # 110 distinct slow misses
        st = _autotune_force(ng, "/_cache_at")   # recompute over the whole window

        # Lower bound is the real oracle: a 40ms origin MUST show up as a
        # measured cost, so 0/garbage still fails. The upper bound only rejects
        # an absurd reading -- a loaded runner (ASan, shared CI) inflates the
        # observed regen well past the nominal 40ms without the module being
        # wrong (cost_ms=488 seen on run 31537424551). Beta is asserted below
        # against the module's own clamp, which is what actually pins the
        # behaviour, so the band here does not need to be tight.
        assert 25 <= st["cost_ms"] <= 2000, f"cost not measured sanely: {st}"
        # beta = clamp(500, cost_ms*1000/20, 3000): any cost_ms >= 60 saturates
        # at BETA_MAX, so the expected verdict is derived, not hardcoded -- it
        # stays exact under a stall instead of flaking.
        beta = st["autotuned_beta"]
        expect_beta = max(500, min(st["cost_ms"] * 1000 // 20, 3000))
        assert beta == expect_beta, \
            f"autotuned beta {beta} != clamp(500, cost_ms*1000/20, 3000)={expect_beta}: {st}"
        assert beta >= 1500, f"autotuned beta not raised: {st}"

        _, _, hb = fetch(ng.port, "/at/probe")
        _, _, hc = fetch(ng.port, "/atc/probe")
        bal = int(hb["x-ct-beta"])
        con = int(hc["x-ct-beta"])
        assert bal == max(500, min(beta, 2000)), \
            f"balanced effective beta {bal} not clamped to its band from {beta}"
        assert con == max(500, min(beta, 1000)), \
            f"conservative effective beta {con} not clamped to its band from {beta}"
        assert con < bal, f"conservative ({con}) should be below balanced ({bal})"
    finally:
        origin.reset_delay()
        drain_origin(origin)   # v8: settle async bg refreshes before next test


def test_autotune_load_factor_under_load(ng: Nginx, origin: Origin) -> None:
    """v4-4: the same slow-miss window that raises beta also publishes a LOAD
    FACTOR (×1000) the request path uses to widen the stale window + lock_ttl.
    load = clamp(1000, cost_ms×100, 4000); a ~40ms regen saturates it at the 4000
    cap. A subsequent high-hit-rate window (not under load) snaps it back to the
    1000 baseline — proving the factor adapts down, not just up."""
    origin.delay = 0.04          # ~40ms regen -> cost×100 >= 4000 -> capped
    try:
        fetch(ng.port, "/at/lseed")              # snapshot the window start
        _fire_misses(ng, "/at/lk", 110)          # 110 distinct slow misses
        st = _autotune_force(ng, "/_cache_at")
        assert 25 <= st["cost_ms"] <= 500, f"cost not measured sanely: {st}"
        load = st["autotuned_load"]
        # cost_ms >= 40 (a real 40ms sleep) => cost×100 >= 4000 => hits the cap.
        assert load == 4000, \
            f"load factor should saturate at the 4000 cap for a ~40ms origin: {st}"
    finally:
        origin.reset_delay()
        drain_origin(origin)

    # Snap-back: a window dominated by HITS (few misses, hit-rate >= 95%) does not
    # qualify as under-load, so the verdict republishes the 1000 baseline. Uses a
    # hit-heavy window (not a fast-miss one) so it is robust under ASan timing.
    fetch(ng.port, "/at/hot")                    # prime (1 miss)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda _: fetch(ng.port, "/at/hot"), range(130)))   # 130 hits
    st2 = _autotune_force(ng, "/_cache_at")
    assert st2["autotuned_load"] == 1000, \
        f"load factor did not snap back to baseline on a non-load window: {st2}"


def test_autotune_load_widens_stale_window(ng: Nginx, origin: Origin) -> None:
    """v4-4 behaviour: with the zone load factor pumped to the cap, an entry that
    is hard-expired by its STATIC stale window (conservative ×2: fresh 1s + stale
    1s = serveable 2s) is still STALE-serveable at t=3s, because the load factor
    widened the serveable stale span (fresh window is NOT touched). Mirror of
    test_preset_window_differs, but here the wider window comes from live load, not
    a preset."""
    origin.delay = 0.04
    try:
        fetch(ng.port, "/atl/seed")
        _fire_misses(ng, "/atl/k", 110)          # pump the zone load factor
        st = _autotune_force(ng, "/_cache_atl")
        assert st["autotuned_load"] >= 2000, f"load not pumped: {st}"
        origin.delay = 0.0   # deliberate, NOT a restore: the probe prime must be
                             # instant so it lands well inside the 1s fresh window.
                             # The finally below does the real restore.
        fetch(ng.port, "/atl/probe")             # prime the probe (fresh 1s)
    finally:
        origin.reset_delay()

    time.sleep(2.3)                              # past static 2s (+0.3), within widened ~5s

    # Burst so single-flight forces losers to serve stale (the dice winner may
    # regenerate); at least one STALE proves the load-widened window held.
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        res = list(pool.map(lambda _: fetch(ng.port, "/atl/probe"), range(16)))
    assert {r[0] for r in res} == {200}, \
        f"load-widen stale burst returned {set(r[0] for r in res)}"
    assert any(h.get("x-cache") == "STALE" for _, _, h in res), \
        ("load-widened stale window should still serve STALE at t=3s (a static "
         "conservative ×2 window would hard-expire and MISS); got "
         + repr(sorted(str(h.get("x-cache")) for _, _, h in res)))
    drain_origin(origin)


def test_autotune_off_by_default(ng: Nginx) -> None:
    """A location WITHOUT cache_turbo_autotune ignores the zone's live verdict and
    always reports its static preset beta (balanced = 1000), even though /ato/
    shares the zone /at/ just autotuned up."""
    _, _, h = fetch(ng.port, "/ato/x")
    assert int(h["x-ct-beta"]) == 1000, \
        f"autotune-off location should show static beta 1000, got {h.get('x-ct-beta')}"


def test_autotune_insufficient_data(ng: Nginx, origin: Origin) -> None:
    """Below MISSES_FLOOR (100) traffic in a window, no verdict is published — the
    fresh zone's autotuned_beta stays 0 (fall back to preset)."""
    origin.delay = 0.04
    try:
        fetch(ng.port, "/ati/seed")              # first request snapshots ~0
        _fire_misses(ng, "/ati/k", 10)           # only 10 < floor
        st = _autotune_force(ng, "/_cache_ati")  # recompute: thin window -> no verdict
        assert st["autotuned_beta"] == 0, f"thin data wrongly tuned: {st}"
    finally:
        origin.reset_delay()
        drain_origin(origin)   # v8: settle async bg refreshes before next test


def test_autotune_churn_disqualifies(ng: Nginx, origin: Origin) -> None:
    """A refresh-dominated window (refreshes/misses > 2) is vetoed by the churn gate
    even though cost+hit-rate would otherwise qualify (cf. test_autotune_raises_*),
    so no verdict is published (autotuned_beta stays 0). The /atch/ location uses an
    aggressive preset (8s entry life), 1s TTL + 1s lock + beta 5.0 so a stale read
    deep in the window certainly refreshes; re-reading the 110 keys for 4 cycles
    drives well over 220 refreshes (> 2x the 110 cold misses) with margin even when
    valgrind slows a cycle. One forced recompute windows the whole run."""
    origin.delay = 0.012         # ~12ms >= COST_MOD (10ms): cost would qualify
    try:
        fetch(ng.port, "/atch/seed")             # first request snapshots ~0
        _fire_misses(ng, "/atch/k", 110)         # 110 cold misses (floor + low hit-rate)
        for _ in range(4):                        # 4 stale refresh cycles
            time.sleep(2.7)                       # past fresh + lock, deep in stale
            _fire_misses(ng, "/atch/k", 110)      # same keys -> refreshes, not misses

        st = _autotune_force(ng, "/_cache_atch")  # recompute over the whole window
        assert st["refreshes"] > 2 * max(1, st["misses"]), \
            f"setup failed to drive churn ratio > 2: {st}"
        assert st["autotuned_beta"] == 0, \
            f"churn-heavy window should be vetoed, got {st}"
    finally:
        origin.reset_delay()
        drain_origin(origin)   # v8: settle async bg refreshes before next test


# --------------------------------------------------------------------------- #
# v13 memcached L2 backend
# --------------------------------------------------------------------------- #

def test_l2_memcached_write_through(ng: Nginx, origin: Origin,
                                    mc: MemcachedServer) -> None:
    """v13: a store under /mc/ writes through to memcached. After caching, the
    blob is present under the mc: key and contains the response body bytes, and
    the L1 hot path still serves the HIT byte-identically."""
    uri = "/mc/store"
    key = l2_key(uri, prefix="mc:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    s, body, h = fetch(ng.port, uri)               # miss -> origin -> store
    assert s == 200, f"mc store status {s}"
    assert "x-cache" not in h, "first request should be a miss"

    # write-through is async/fire-and-forget; give it a moment to land
    assert wait_for(lambda: mc.exists(key)), \
        f"L2 key {key} never appeared in memcached"
    stored = mc.get(key)
    assert stored is not None and len(stored) > len(body), \
        f"stored blob ({len(stored or b'')}B) smaller than body"
    assert b"gen-" in stored, "stored blob missing response body"

    # L1 still serves the hit (write-through must not disturb the hot path)
    _, b2, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "HIT" and b2 == body, "L1 hit broken after L2 set"


def test_l2_memcached_cross_instance_fill(ng: Nginx, origin: Origin,
                                          mc: MemcachedServer) -> None:
    """v13: an L1 miss fills from memcached. A second, independent nginx with a
    cold L1 but the same memcached serves the object the first node cached,
    without hitting the origin again."""
    uri = "/mc/p2"
    key = l2_key(uri, prefix="mc:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    # Instance A: cold -> origin -> writes L1 + L2
    s, body_a, ha = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in ha, "A should miss to origin first"
    assert wait_for(lambda: mc.exists(key)), "A never wrote the object to L2"
    drain_origin(origin)
    origin_after_a = origin.hits

    # Instance B: separate nginx, cold L1, same memcached + same origin
    b = Nginx(ng.binary, ng.module, ng.root.parent / "server-b-mc",
              ng.port + PORT_OFFSETS["l2_memcached_cross_instance_fill_b"],
              ng.origin_port, ng.runner_raw,
              ng.single_process, memcached_port=ng.memcached_port)
    b.write_config()
    b.config_test()
    b.start()
    try:
        s2, body_b, hb = fetch(b.port, uri)
        assert s2 == 200, f"B status {s2}"
        assert body_b == body_a, f"B body {body_b!r} != A body {body_a!r}"
        assert hb.get("x-cache") == "HIT", \
            f"B X-Cache={hb.get('x-cache')} (expected an L2-fill HIT)"
        assert origin.hits == origin_after_a, \
            f"origin was hit on the L2 fill ({origin.hits} vs {origin_after_a})"

        # B now has it in L1 too: second read is a plain L1 HIT
        _, body_b2, hb2 = fetch(b.port, uri)
        assert hb2.get("x-cache") == "HIT" and body_b2 == body_a
        assert origin.hits == origin_after_a, "origin hit on B's L1 hit"

        time.sleep(0.2)
        b.stop()
        b.assert_clean_logs()
    finally:
        b.stop()


# P4-3: wire value of NGX_HTTP_CACHE_TURBO_BLOBF_HDRS_VETTED. Spelled out
# rather than imported -- see the twin in areas/l2.py.
BLOBF_HDRS_VETTED = 0x0020


def test_l2_memcached_forged_vetted_bit_does_not_bypass_header_gate(
        ng: Nginx, origin: Origin, mc: MemcachedServer) -> None:
    """P4-3: the memcached twin of
    test_l2_forged_vetted_bit_does_not_bypass_header_gate (areas/l2.py).

    BLOBF_HDRS_VETTED is stripped at L2 INGRESS, and there are exactly two
    ingress points: redis.c and memcached.c, each assigning ctx->l2_blob from
    its own private r->pool copy. They are separate call sites in separate
    files, so a fix applied to one and forgotten on the other leaves a live
    header-injection bypass on every deployment using the other backend --
    and the redis test would stay green throughout. This test is what makes
    the enumeration ("both ingress points, therefore all consumers") an
    asserted fact rather than a claim in a comment.

    Seed memcached directly with a blob carrying the AUD-HDR1 primitives AND
    a forged vetted bit; the fill must still run the full gate."""
    uri = "/mc/forged-vetted"
    key = l2_key(uri, prefix="mc:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    seeded = b"mc-forged-vetted-body\n"
    blob = make_ctb5_blob(seeded, headers={
        # positive control: must survive, else the clean assertions are vacuous.
        "Content-Type":       "text/plain",
        "X-Split":            "ok\r\nInjected: yes",
        "Transfer-Encoding":  "chunked",
        "Set-Cookie":         "sess=attacker",
    }, flags=BLOBF_HDRS_VETTED, location="/mc/")

    assert struct.unpack_from("<H", blob, 6)[0] & BLOBF_HDRS_VETTED, \
        "the seeded blob does not carry BLOBF_HDRS_VETTED; this test would " \
        "prove nothing about the forged-bit path"

    wire = l2_envelope(key, blob)      # key-bound L2 envelope + CTB5 blob
    resp = mc.command(
        b"set " + key.encode() + b" 0 60 "
        + str(len(wire)).encode() + b"\r\n" + wire + b"\r\n")
    assert b"STORED" in resp, f"failed to seed the forged blob: {resp!r}"

    origin_before = origin.hits

    head, body = _wire_response(ng.port, uri)
    low = head.lower()
    assert b"injected" not in low, \
        "memcached L2 fill: a forged BLOBF_HDRS_VETTED bit switched off the " \
        f"restore-side header gate -- CRLF SPLIT into a new header.\n{head!r}"
    assert b"\nset-cookie:" not in low, \
        f"memcached L2 fill: forged vetted bit let Set-Cookie through\n{head!r}"
    assert b"\ntransfer-encoding:" not in low, \
        f"memcached L2 fill: forged vetted bit let Transfer-Encoding " \
        f"through\n{head!r}"
    assert b"\ncontent-type: text/plain" in low, \
        f"memcached L2 fill: benign header did NOT survive, so the clean " \
        f"assertions above prove nothing\n{head!r}"
    assert body == seeded, f"served body {body!r} is not the seeded body"
    assert b"x-cache: hit" in low, \
        "the seeded object was not served from memcached -- this test never " \
        "reached the restore path"
    assert origin.hits == origin_before, \
        "origin was consulted, so the response is not the forged blob"


def test_l2_memcached_purge_key_drops_l2(ng: Nginx, origin: Origin,
                                         mc: MemcachedServer) -> None:
    """v13: a single-key purge on the memcached-aware admin endpoint also deletes
    the entry from memcached (not just L1), so the next miss cannot be silently
    refilled from L2."""
    uri = "/mc/purgekey"
    key = l2_key(uri, prefix="mc:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    s, body_a, h = fetch(ng.port, uri)             # miss -> origin -> L1 + L2
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: mc.exists(key)), "write-through never reached L2"

    # purge the key via the memcached-aware admin endpoint
    s, _, _ = fetch(ng.port, f"/_cache_mc?key={uri}", method="POST")
    assert s == 200, f"purge status {s}"

    # the L2 entry must actually be gone (fire-and-forget delete)
    assert wait_for(lambda: not mc.exists(key)), \
        "single-key purge did not drop the entry from memcached"

    # next read misses to a fresh origin generation, not an L2 refill
    origin_before = origin.hits
    s, body_b, h3 = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h3, \
        f"post-purge read should miss to origin, got {h3.get('x-cache')}"
    assert origin.hits == origin_before + 1, \
        "origin not consulted after purge (L2 still served)"
    assert body_b != body_a, "post-purge body should be a fresh generation"


def test_l1_vary_language_region_purge(ng: Nginx, origin: Origin) -> None:
    """C1: with no L2, a PURGE of the base drops every region variant."""
    p = "/cor5l1/region?v=al"
    before = {}
    for lang in ("pt-BR", "pt-PT"):
        _, before[lang], _ = _ok(ng.port, p, {"Accept-Language": lang})
        _, body, h = _ok(ng.port, p, {"Accept-Language": lang})
        assert h.get("x-cache") == "HIT" and body == before[lang], (lang, h)
    assert before["pt-BR"] != before["pt-PT"], "regions shared a variant"
    status, reply, _ = fetch_raw(ng.port, p, method="PURGE")
    assert status == 200, (status, reply)
    for lang, old in before.items():
        status, body, h = fetch(ng.port, p, {"Accept-Language": lang})
        assert status == 200 and "x-cache" not in h and body != old, \
            (lang, "survived PURGE", status, h)


def test_l2_vary_language_region_purge(ng: Nginx, origin: Origin,
                                       redis: RedisServer) -> None:
    """C1 + Redis: each region has its own L2 object, both are members of the
    per-base variant index, and one PURGE of the base removes both objects from
    L2 and L1."""
    import json
    p = "/cor5lang/tag/p?v=al&k=purge"
    base = "cor5lang:purge"
    index = "ct:tag: " + l2_key(f"{base}\x1fvaridx", prefix="")
    keys = {lang: l2_key(f"{base}\x1fgen=0\x1flang2={lang.lower()}")
            for lang in ("pt-BR", "pt-PT")}
    before = {}
    for lang, key in keys.items():
        _, before[lang], _ = _ok(ng.port, p, {"Accept-Language": lang})
        assert wait_for(lambda key=key: redis.cli("EXISTS", key) == "1"), \
            f"{lang} variant never reached Redis under {key}"
    assert before["pt-BR"] != before["pt-PT"], "regions shared a variant"
    assert wait_for(lambda: redis.cli("SCARD", index) == "2"), \
        ("variant index is short", redis.cli("SMEMBERS", index))

    status, reply, _ = fetch_raw(ng.port, p, method="PURGE")
    assert status == 200 and json.loads(reply)["purged"] >= 2, (status, reply)
    for lang, key in keys.items():
        assert redis.cli("EXISTS", key) == "0", f"{lang} survived PURGE in L2"
    for lang, old in before.items():
        status, body, h = fetch(ng.port, p, {"Accept-Language": lang})
        assert status == 200 and "x-cache" not in h and body != old, \
            (lang, "survived PURGE", status, h)


@contextlib.contextmanager
def _lang_node(ng: Nginx, mode: str):
    """A second nginx with a cold L1 and the same Redis. Yields its port. In
    `default` mode its /cor5lang/old/ has no cache_turbo_vary_language."""
    node = Nginx(ng.binary, ng.module, ng.root.parent / f"server-b-lang-{mode}",
                 ng.port + PORT_OFFSETS["l2_cross_instance_fill_b"],
                 ng.origin_port, ng.runner_raw, ng.single_process,
                 redis_port=ng.redis_port)
    write = node.write_config

    def write_mode(sr_off: bool = False) -> None:
        write(sr_off)
        conf = node.root / "conf" / "nginx.conf"
        head, sep, tail = conf.read_text().partition("location /cor5lang/old/ {")
        line = "cache_turbo_vary_language primary;"
        assert sep and line in tail.partition("}")[0], "config moved"
        conf.write_text(head + sep + tail.replace(line, "", 1))

    if mode == "default":
        node.write_config = write_mode
    node.write_config()
    node.config_test()
    node.start()
    try:
        yield node.port
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()


def test_l2_vary_language_upgrade_keys(ng: Nginx, origin: Origin,
                                       redis: RedisServer) -> None:
    """C1 upgrade: releases before cache_turbo_vary_language stored language
    variants under "lang=<primary subtag>". Such an entry may hold any region's
    body, so the default mode must never answer from it, not even for the bare
    subtag; `primary` must keep using exactly that key.

    A page belongs to its place, so the readers are two more nodes with a cold
    L1 asking /cor5lang/old/ itself: one unchanged (`primary`) and one without
    the directive (the default). All share the cache key and Redis prefix."""
    old = "/cor5lang/old/p?v=al&k=upgrade"
    key = "cor5lang:upgrade"

    _, first, h = _ok(ng.port, old, {"Accept-Language": "pt-PT"})
    assert "x-cache" not in h, h
    assert wait_for(lambda: redis.cli(
        "EXISTS", l2_key(f"{key}\x1fgen=0\x1flang=pt")) == "1"), \
        "primary mode no longer writes the key of earlier releases"
    assert wait_for(lambda: redis.cli(
        "EXISTS", l2_key(f"{key}\x1fvarymark")) == "1"), "marker never reached Redis"

    # Positive control: the entry is readable from L2 at this place.
    with _lang_node(ng, "primary") as port:
        _, body, h = _ok(port, old, {"Accept-Language": "pt-BR"})
        assert h.get("x-cache") == "HIT" and body == first, (h, body)

        # A tab or comma in front is not part of the tag, in `primary` mode
        # either: the value is of the class "pt" and no "\tpt" entry is written.
        for lang in ("\tpt-BR", ",pt-BR"):
            _, body, h = _ok(port, old, {"Accept-Language": lang})
            assert h.get("x-cache") == "HIT" and body == first, (lang, h, body)
    assert redis.cli(
        "EXISTS", l2_key(f"{key}\x1fgen=0\x1flang=\tpt")) == "0", \
        "a leading tab reached the key"

    with _lang_node(ng, "default") as port:
        for lang in ("pt", "pt-PT", "pt-BR"):
            status, body, h = fetch(port, old, {"Accept-Language": lang})
            assert status == 200 and "x-cache" not in h and body != first, \
                (f"default mode answered {lang!r} from an old coarse entry",
                 status, h)


def test_l2_backend_inheritance_child_redis_over_parent_memcached(
        ng: Nginx, origin: Origin, redis: RedisServer,
        mc: MemcachedServer) -> None:
    """Precedence regression (bug FIXED 2026-06-12): a child location naming
    cache_turbo_redis, enclosed by a parent naming cache_turbo_memcached, must
    drive its OWN address with the Redis backend — not inherit the parent's
    memcached=1 at merge (which would select the memcached driver for a redis://
    address). The redis directive pins memcached=0 for this reason; this locks it.

    Assertion: a store under the child writes through to REDIS (ct: key) and NOT
    to memcached (mc: key). If the fix regressed, the blob would land in memcached
    (parent's inherited backend) and the Redis key would never appear."""
    uri = "/mcinh/child/store"
    r_key = l2_key(uri, prefix="ct:")   # where it must land (child = Redis)
    m_key = l2_key(uri, prefix="mc:")   # where it must NOT land (parent memcached)
    redis.cli("DEL", r_key)
    mc.command(b"delete " + m_key.encode() + b"\r\n")

    s, _body, h = fetch(ng.port, uri)               # miss -> origin -> store
    assert s == 200, f"child store status {s}"
    assert "x-cache" not in h, "first request should be a miss"

    # write-through is async; the child's own (Redis) backend must receive it
    assert wait_for(lambda: redis.cli("EXISTS", r_key) == "1"), \
        f"child cache_turbo_redis store never reached Redis ({r_key}) — the child " \
        "likely inherited the parent's memcached backend (precedence regression)"
    # and the parent's memcached backend must stay untouched by the child
    assert not mc.exists(m_key), \
        f"child store leaked into the parent's memcached backend ({m_key})"

    # sanity: the parent location itself still uses memcached (not poisoned by
    # the child's redis override the other way around)
    puri = "/mcinh/parent-x"
    pm_key = l2_key(puri, prefix="mc:")
    pr_key = l2_key(puri, prefix="ct:")
    redis.cli("DEL", pr_key)
    mc.command(b"delete " + pm_key.encode() + b"\r\n")
    ps, _, ph = fetch(ng.port, puri)
    assert ps == 200 and "x-cache" not in ph, "parent prime should miss"
    assert wait_for(lambda: mc.exists(pm_key)), \
        "parent cache_turbo_memcached store never reached memcached"
    assert redis.cli("EXISTS", pr_key) == "0", \
        "parent store leaked into Redis (backend identity crossed)"


def test_mc_keepalive_reuse(ng: Nginx, origin: Origin,
                            mc: MemcachedServer) -> None:
    """D-O1 primary crash path: a memcached L2 op GET-pools its connection, and
    the very next op (the write-through SET) REUSES it, then re-pools it. Before
    the fix, mc_connect's reuse branch left op->peer.name NULL, so the SET's
    re-pool (op_done -> ka_save, which dereferences op->peer.name) SIGSEGV'd the
    worker on a plain L1 miss. This exercises that exact GET-pool -> SET-reuse
    -> re-pool cycle across a burst and proves (a) the worker survives it and
    (b) the pool actually reuses connections (few new accepts vs connect-per-op).

    /mcka/ has keepalive=4; /mc/ connects per op. We measure memcached's accept
    count across an identical burst on each and assert the pool cut the churn --
    the same connect-per-op vs reuse contrast the Redis test_l2_keepalive_reuse
    makes, but on the driver the fix touched.
    """
    n = 40
    stamp = time.time()

    def burst(prefix: str) -> int:
        # Subtract our OWN stats connection once, on the closing reading only.
        # total_connections() opens a connection to ask, so the closing probe is
        # inside its own answer while the opening probe's is already inside
        # `before`. Subtracting on both readings cancels out and leaves every
        # burst reporting nginx's accepts + 1 -- which `warm <= pool_size` below
        # has no headroom to absorb.
        before = mc.total_connections()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            list(ex.map(lambda i: fetch(ng.port, f"{prefix}reuse-{stamp}-{i}"),
                        range(n)))
        time.sleep(0.6)   # let fire-and-forget SETs finish + conns settle
        return mc.total_connections() - 1 - before

    workers_before = ng.worker_pids()

    off = burst("/mc/")      # connect-per-op memcached location: ~2N accepts
    on = burst("/mcka/")     # keepalive on: a small bounded number, then reuse

    # The worker must have survived the GET-pool -> SET-reuse -> re-pool cycle.
    if not ng.single_process:
        assert ng.worker_pids() == workers_before, (
            "worker PID set changed during a keepalive reuse burst -- a worker "
            "crashed (D-O1 NULL op->peer.name on the mc_connect reuse path)")

    assert off > n, f"connect-per-op baseline too low ({off}); expected > {n}"
    assert on * 2 < off, \
        f"memcached keepalive did not cut connection churn (on={on}, off={off})"

    # pool kept a live conn: a subsequent op still hits + serves
    _, _, h = fetch(ng.port, f"/mcka/reuse-{stamp}-0")   # now an L1 HIT
    assert h.get("x-cache") == "HIT", "keepalive location broke the hot path"


def test_mc_keepalive_zero_does_not_drain_pool(ng: Nginx, origin: Origin,
                                               mc: MemcachedServer) -> None:
    """MC-A2: a location with keepalive=0 must neither borrow from nor drain the
    pool a DIFFERENT location filled for the SAME memcached peer. /mcka/ has
    keepalive=4 and /mcka0/ points at the same address with keepalive=0.

    Prime /mcka/ so idle sockets sit in the pool, run a burst through /mcka0/,
    then run a burst through /mcka/ again. If the zero location borrowed pooled
    sockets it would close each one after its op (ka_save refuses to re-pool at
    keepalive=0), so the second /mcka/ burst would have to re-dial and its accept
    count would jump to the connect-per-op level. With the fix the zero location
    dials its own connections and /mcka/'s pool is untouched."""
    n = 12
    stamp = time.time()

    def burst(prefix: str, tag: str) -> int:
        before = mc.total_connections() - 1
        for i in range(n):
            fetch(ng.port, f"{prefix}drain-{tag}-{stamp}-{i}")
        time.sleep(0.6)          # let fire-and-forget SETs settle
        return mc.total_connections() - 1 - before

    workers_before = ng.worker_pids()

    burst("/mcka/", "prime")             # fill the pool
    zero = burst("/mcka0/", "zero")      # keepalive=0: fresh conn per op
    warm = burst("/mcka/", "warm")       # pool must still be warm

    if not ng.single_process:
        assert ng.worker_pids() == workers_before, \
            "worker crashed during the mixed keepalive=0 / keepalive=4 burst"

    assert zero >= 2 * n - 2, \
        f"keepalive=0 location did not dial per op (accepts={zero}, ops={n})"
    # The pool holds 4 idle sockets. If /mcka0/ borrowed them it closed each one
    # after its op (ka_save refuses to re-pool at keepalive=0), so a drained pool
    # re-dials essentially per op and `warm` climbs to the connect-per-op level
    # `zero` (~2N). Untouched, the warm burst reuses what is already pooled.
    #
    # Bound is the pool size, not an exact count: the earlier `warm <= 1` form
    # was over-tight, because `warm` counts accepts across a 4-socket pool shared
    # with the fire-and-forget SET path, so under ASan a burst can legitimately
    # re-dial more than one without the pool having been drained. 4 is still far
    # below the drain level, so the defect this was written for (D-O1 ka_save at
    # keepalive=0) fails just as loudly.
    pool_size = 4                # /mcka/ in test_runtime_base nginx_config(): keepalive=4
    assert warm <= pool_size, (
        "the keepalive=0 location drained the shared peer's pool: the warm "
        f"burst re-dialled {warm} connection(s), at/above the pooled-socket count "
        f"{pool_size} (zero={zero}, ops={n})")


def test_mc_keepalive_idle_timeout_drops(ng: Nginx, origin: Origin,
                                         mc: MemcachedServer) -> None:
    """D-O1 idle-timer branch of mc_ka_close_handler (ev->timedout): a pooled
    memcached connection left idle past keepalive_timeout must be dropped by the
    timer handler, not leak or crash the worker. /mckashort/ has a 1s idle
    timeout. Prime a pooled conn, wait past it, and assert the worker survives
    and the next op still serves (re-dialing a fresh conn transparently).

    The peer-event branch is covered by test_mc_keepalive_server_close_survives;
    this covers the timedout branch the server-close test never reaches."""
    uri = "/mckashort/idle"
    key = l2_key(uri, prefix="mcks:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    s, body, _ = fetch(ng.port, uri)
    assert s == 200, "prime should miss to origin"
    assert wait_for(lambda: mc.exists(key)), \
        "write-through never reached memcached (no conn to pool)"

    workers_before = ng.worker_pids()

    # Idle timeout is 1s; wait comfortably past it so the read timer fires and
    # mc_ka_close_handler drops the pooled slot via the ev->timedout path.
    time.sleep(1.3)

    if not ng.single_process:
        assert ng.worker_pids() == workers_before, (
            "worker PID set changed while a pooled conn idle-timed-out -- the "
            "idle-timer close handler crashed (D-O1 timedout branch)")

    # A fresh op re-dials transparently and still serves from L1.
    s2, body2, h2 = fetch(ng.port, uri)
    assert s2 == 200 and h2.get("x-cache") == "HIT" and body2 == body, \
        "worker no longer serves the L1 hit after the pooled conn idle-timeout"


def test_mc_dirty_reply_not_pooled(ng: Nginx, origin: Origin) -> None:
    """D-O2: a memcached reply that does not end at a clean protocol boundary
    (trailing junk past END / STORED) must NOT be returned to the keepalive pool.
    The connection is closed instead, so a later reuse can never resume in the
    middle of a stale reply and desync the stream.

    /mcdirty/ (keepalive=4) points at a fake memcached that appends garbage after
    every framed reply. We drive a burst of DISTINCT cold keys -- each is an L1
    miss -> memcached GET (miss) -> origin -> L1 store + write-through memcached
    SET, i.e. two memcached ops per key. With the clean gate, every one of those
    connections is closed (the reply had trailing bytes), so the fake sees about
    one accept per op. The pre-fix driver pooled those unclean connections and
    reused them, collapsing the accept count far below the op count.

    Negative control (PROVEN by reverting op->clean + its gate in the driver and
    rebuilding the .so): dirty conns get pooled -> `accepts` drops ~10x -> the
    assertion below fires. The worker-PID check also catches a crash on the
    unclean path."""
    dirty = DirtyMemcached(ng.port + PORT_OFFSETS["mc_dirty_reply"])
    dirty.start()
    try:
        n = 30
        stamp = time.time()
        workers_before = ng.worker_pids()

        def one(i: int) -> int:
            s, _, _ = fetch(ng.port, f"/mcdirty/d-{stamp}-{i}")
            return s

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            statuses = list(ex.map(one, range(n)))
        time.sleep(0.6)   # let fire-and-forget SETs land + connections settle

        assert all(s == 200 for s in statuses), \
            f"a /mcdirty/ request failed (worker wedged on an unclean conn?): {statuses}"

        if not ng.single_process:
            assert ng.worker_pids() == workers_before, (
                "worker PID set changed during the dirty-reply burst -- a worker "
                "crashed handling an unclean memcached connection (D-O2)")

        # ~2N ops, each on its own fresh connection when the clean gate closes the
        # unclean ones. `>= n` sits ~2x under the pooled-none expectation (~2N) and
        # well above the reuse case (~pool size). Generous slack for scheduling.
        assert dirty.accepts >= n, (
            f"dirty memcached connections were reused ({dirty.accepts} accepts for "
            f"{n} cold keys / ~{2 * n} ops) -- an unclean reply was pooled (D-O2)")
    finally:
        dirty.stop()


def test_mc_set_ack_is_recognized_and_pools(ng: Nginx, origin: Origin) -> None:
    """R4-3: the SET/DELETE ack strings must still be RECOGNIZED after the
    first-byte dispatch in mc_read_drain(), or the write-through connection is
    never pooled.

    This is the negative control the ack-matching code otherwise has none for.
    test_mc_keepalive_reuse() does NOT cover it: pooling there is dominated by
    the GET path, which sets op->clean in a DIFFERENT function
    (mc_get_read, memcached.c:~1210). Breaking the SET ack match in
    mc_read_drain() leaves the GET half pooling happily, and that test's
    `on * 2 < off` margin absorbs the loss -- verified by mutating the 'S' arm
    to compare "STORAGE": test_mc_keepalive_reuse still PASSED.

    So this test isolates the ack path. It reuses DirtyMemcached with
    `trailer=b""`, which makes it a CLEAN memcached: every reply ends exactly at
    its CRLF, so `line == op->recv_len` holds and the ONLY thing standing
    between the reply and a pooled connection is the STORED/DELETED/NOT_FOUND
    match itself. /mcdirty/ carries keepalive=4.

    Each distinct cold key drives GET (miss) -> origin -> L1 store +
    write-through SET, i.e. two ops. With the ack recognized, connections are
    returned to the pool and the fake sees far fewer accepts than ops. With the
    ack match broken, every SET reply is judged unpoolable, its connection is
    closed, and accepts climb to roughly one per op.

    Negative control (OBSERVED, not assumed): mutating the 'S' arm to
    ngx_strncmp(op->recv, "STORAGE", 7) and rebuilding reds this assertion."""
    clean = DirtyMemcached(ng.port + PORT_OFFSETS["mc_dirty_reply"],
                           trailer=b"")
    clean.start()
    try:
        n = 20
        stamp = time.time()

        def one(i: int) -> int:
            s, _, _ = fetch(ng.port, f"/mcdirty/ack-{stamp}-{i}")
            return s

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            statuses = list(ex.map(one, range(n)))
        time.sleep(0.6)   # let the fire-and-forget SETs land

        assert all(s == 200 for s in statuses), \
            f"a /mcdirty/ request failed against a CLEAN fake memcached: {statuses}"

        # ~2N ops. Pooling works => well under N accepts. Ack match broken =>
        # every SET closes its conn, pushing accepts toward ~2N. n is the
        # midpoint and leaves generous slack for scheduling on both sides.
        assert clean.accepts < n, (
            f"a clean memcached reply was NOT pooled ({clean.accepts} accepts "
            f"for {n} cold keys / ~{2 * n} ops) -- the SET/DELETE ack in "
            f"mc_read_drain() is no longer recognized (R4-3)")
    finally:
        clean.stop()


def test_redis_dirty_reply_not_pooled(ng: Nginx) -> None:
    """Redis GET and write-drain keepalive require one exact RESP boundary.

    The fake peer returns a valid frame plus one byte of the next frame. Each
    distinct cold key drives GET -> origin -> SET. Both replies are dirty, so
    every operation must close instead of pooling the socket.
    """
    dirty = DirtyRedis(ng.port + PORT_OFFSETS["redis_dirty_reply"])
    dirty.start()
    try:
        n = 10
        stamp = time.time()
        for i in range(n):
            s, _, _ = fetch(ng.port, f"/redisdirty/d-{stamp}-{i}")
            assert s == 200, f"dirty Redis request {i} failed with {s}"

        assert wait_for(lambda: dirty.accepts >= 2 * n, timeout=3.0), (
            f"dirty Redis connections were reused ({dirty.accepts} accepts for "
            f"{n} cold keys / {2 * n} GET+SET operations)")
    finally:
        dirty.stop()


def test_mc_keepalive_server_close_survives(ng: Nginx, origin: Origin,
                                            mc: MemcachedServer) -> None:
    """D-O1: an idle memcached keepalive connection whose server drops it must
    NOT crash the worker.

    The /mcka/ location runs the memcached L2 backend with a keepalive pool.
    After a write-through SET the driver parks the connection idle in the pool.
    When the memcached server then closes that idle connection, epoll wakes
    c->read; the pooled slot must carry a close-on-readable handler that drops
    it. The driver used to leave c->read->handler == NULL there, so the wakeup
    dereferenced NULL and SIGSEGV'd the worker. We detect a crash by watching
    the worker PID set: a segfaulting worker is replaced by the master, so the
    set changes; a healthy worker keeps its PID and keeps serving the L1 hit.

    Multi-worker mode only (single_process has no worker to lose + no PID set).
    """
    if ng.single_process:
        return

    uri = "/mcka/keepme"
    key = l2_key(uri, prefix="mck:")
    mc.command(b"delete " + key.encode() + b"\r\n")

    # Miss -> origin -> L1 + write-through SET. The SET op pools its connection
    # idle when it finishes (op_done -> ka_save).
    s, body, h = fetch(ng.port, uri)
    assert s == 200 and "x-cache" not in h, "prime should miss to origin"
    assert wait_for(lambda: mc.exists(key)), \
        "write-through never reached memcached (no conn to pool)"

    workers_before = ng.worker_pids()
    assert workers_before, "expected at least one worker in multi-process mode"

    # Server drops every connection, including the idle pooled one. This is what
    # wakes the pooled conn's read event on the worker.
    mc.stop()

    # Give epoll a moment to deliver the readable/closed event to the worker and
    # run its handler. On the unpatched (NULL-handler) driver the worker would
    # SIGSEGV here and the master would fork a replacement with a new PID.
    deadline = time.time() + 2.0
    while time.time() < deadline:
        if ng.worker_pids() != workers_before:
            break
        time.sleep(0.05)

    assert ng.worker_pids() == workers_before, (
        "worker PID set changed after the memcached server dropped an idle "
        "pooled connection -- a worker crashed (D-O1 NULL close handler)")

    # And the worker is still healthy: the already-cached object still serves
    # from L1 without the (now dead) memcached backend.
    s2, body2, h2 = fetch(ng.port, uri)
    assert s2 == 200 and h2.get("x-cache") == "HIT" and body2 == body, \
        "worker no longer serves the L1 hit after the pooled-conn close event"
