"""cache-turbo runtime tests — policy area.

Split out of ci/tools/test_runtime.py (MAINT-T1). Tests live here; the fixtures,
Origin/Nginx harness and helpers stay in test_runtime_base. test_runtime
star-imports this module, so every test stays reachable as
``test_runtime.<name>`` (run_named.py) and as a bare name inside run_all()
(lint-orphan-tests.py).
"""

from __future__ import annotations

# Underscore-prefixed names are NOT re-exported by `import *`, so the
# private helpers this module actually calls are imported explicitly.
import contextlib
import datetime
import email.utils
import socketserver
import struct

from nginx_config import php_fpm_template, trusted_hop_template
from test_runtime_base import *
from test_runtime_base import (
    _admin_stat,
    _bump_conn,
    _config_accepts,
    _config_rejects,
)


def test_no_cache_set_cookie(ng: Nginx) -> None:
    """RFC 9111 floor: a Set-Cookie response is never stored (it carries
    per-client state) — repeated reads keep hitting the origin."""
    s1, b1, h1 = fetch(ng.port, "/cc/setcookie")
    assert s1 == 200 and "x-cache" not in h1, "first read should be a miss"
    _s2, b2, h2 = fetch(ng.port, "/cc/setcookie")
    assert "x-cache" not in h2, "Set-Cookie response must not be cached"
    assert b1 != b2, "both reads should have gone to the origin"


def test_p58_default_off_set_cookie_still_refused(ng: Nginx) -> None:
    """P5-8 NEGATIVE CONTROL. Without cache_turbo_ignore_set_cookie the floor is
    byte-identical to before the directive existed: /scdefault/ has no ignore
    list, so a response setting a cookie whose name IS on the /scign/ list is
    still refused.

    This is the test that proves the COMPILED-IN default is OFF, and it is
    deliberately NOT /cc/: that location inherits the server-level wordpress
    preset, so its refusal is over-determined by the preset veto and would stay
    green even if the relax shipped on by default. /scdefault/ sets
    `cache_turbo_backend none`, so the ONLY thing refusing the store here is the
    directive's own default. Every other P5-8 case opts in explicitly and would
    pass even if the relax were unconditional."""
    _, b1, h1 = fetch(ng.port, "/scdefault/p58listed")
    assert "x-cache" not in h1, "first read should be a miss"
    _, b2, h2 = fetch(ng.port, "/scdefault/p58listed")
    assert "x-cache" not in h2, \
        ("default-off: a Set-Cookie response must not be stored without "
         f"cache_turbo_ignore_set_cookie; got X-Cache={h2.get('x-cache')}")
    assert b1 != b2, "both reads should have gone to the origin"


def test_p58_listed_cookie_is_stored(ng: Nginx) -> None:
    """P5-8: one Set-Cookie, name on the list, no key cookie configured => the
    response IS stored and the second read is a HIT."""
    fetch(ng.port, "/scign/p58listed")                     # prime (miss, stores)
    _, _, h = fetch(ng.port, "/scign/p58listed")
    assert h.get("x-cache") == "HIT", \
        ("a Set-Cookie naming a listed cookie must be storable; got "
         f"X-Cache={h.get('x-cache')}")


def test_p58_stored_blob_carries_no_set_cookie(ng: Nginx) -> None:
    """P5-8, the security assertion: the relax changes WHETHER the body is
    stored, never WHAT is stored. The HIT served from the blob must carry NO
    Set-Cookie at all — otherwise one visitor's cookie replays to every other
    client from a SHARED entry.

    Asserted on the HIT (served from the stored bytes), not on the MISS: the miss
    is a pass-through from the origin and legitimately carries the cookie."""
    _, _, hm = fetch(ng.port, "/scign/p58multi")           # prime (miss, stores)
    assert "set-cookie" in hm, \
        "fixture check: the origin MISS must carry Set-Cookie, else this proves nothing"
    _, _, h = fetch(ng.port, "/scign/p58multi")
    assert h.get("x-cache") == "HIT", \
        f"expected a HIT to inspect the stored bytes; got X-Cache={h.get('x-cache')}"
    assert "set-cookie" not in h, \
        ("the stored blob must NOT replay Set-Cookie to another client; got "
         f"{h.get('set-cookie')!r} — cross-user cookie disclosure")


def test_p58_all_listed_multi_is_stored(ng: Nginx) -> None:
    """P5-8: SEVERAL Set-Cookie fields, every one on the list => stored. Pairs
    with test_p58_one_unlisted_refuses: same multi-header shape, opposite
    verdict, so the difference is the unlisted NAME and nothing else."""
    fetch(ng.port, "/scign/p58multi")                      # prime (miss, stores)
    _, _, h = fetch(ng.port, "/scign/p58multi")
    assert h.get("x-cache") == "HIT", \
        ("several Set-Cookie fields, all listed, must be storable; got "
         f"X-Cache={h.get('x-cache')}")


def test_p58_one_unlisted_refuses(ng: Nginx) -> None:
    """P5-8, THE assertion that matters most. Three Set-Cookie fields: _ga
    (listed), sessionid (NOT listed), ab_bucket (listed). One unlisted name
    among several listed ones must refuse the whole store.

    This is what a guard that stops at the first Set-Cookie, that ORs the per-
    header verdicts instead of ANDing them, or that checks only the last field,
    gets wrong — and getting it wrong stores a real session cookie's response
    into a SHARED entry."""
    _, b1, h1 = fetch(ng.port, "/scign/p58mixed")
    assert "x-cache" not in h1, "first read should be a miss"
    _, b2, h2 = fetch(ng.port, "/scign/p58mixed")
    assert "x-cache" not in h2, \
        ("ONE unlisted Set-Cookie (sessionid) among listed ones must refuse the "
         f"store; got X-Cache={h2.get('x-cache')} — a per-user session cookie's "
         "response was cached in a shared entry")
    assert b1 != b2, "both reads should have gone to the origin"


def test_p58_key_cookie_vetoes_the_relax(ng: Nginx) -> None:
    """P5-8 HARD VETO. /scignkc/ carries the SAME ignore list as /scign/ plus a
    DIY cache_turbo_key_cookie. Value-keying means a request without the cookie
    hashes to the ANONYMOUS entry while the response establishes the segment —
    the transition race the unconditional floor was protecting. With any key
    cookie configured the relax must be off entirely, so the case that STORES
    under /scign/ must be REFUSED here.

    The veto is on the configuration, not on which cookie this response sets:
    an operator whose ignore list omits a key cookie must not silently reopen
    the race."""
    _, b1, h1 = fetch(ng.port, "/scignkc/p58listed")
    assert "x-cache" not in h1, "first read should be a miss"
    _, b2, h2 = fetch(ng.port, "/scignkc/p58listed")
    assert "x-cache" not in h2, \
        ("a configured key cookie must veto the Set-Cookie relax regardless of "
         f"the ignore list; got X-Cache={h2.get('x-cache')} — the key-cookie "
         "transition race was reopened")
    assert b1 != b2, "both reads should have gone to the origin"


def test_p58_backend_preset_vetoes_the_relax(ng: Nginx) -> None:
    """P5-8 HARD VETO, preset arm. /scignpreset/ carries the same ignore list as
    /scign/ but omits `cache_turbo_backend none`, so it inherits the server-level
    wordpress preset. Any active backend preset vetoes the relax.

    The veto is on a preset being ACTIVE rather than on the preset declaring key
    cookies today: presets gain key cookies over time, and a relax that silently
    switches itself back on when a preset is extended is exactly the regression
    this veto exists to prevent.

    Pairs with test_p58_listed_cookie_is_stored: identical URI marker, identical
    ignore list, opposite verdict, and the only difference is the preset."""
    _, b1, h1 = fetch(ng.port, "/scignpreset/p58listed")
    assert "x-cache" not in h1, "first read should be a miss"
    _, b2, h2 = fetch(ng.port, "/scignpreset/p58listed")
    assert "x-cache" not in h2, \
        ("an active backend preset must veto the Set-Cookie relax; got "
         f"X-Cache={h2.get('x-cache')}")
    assert b1 != b2, "both reads should have gone to the origin"


def test_p58_malformed_set_cookie_fails_closed(ng: Nginx) -> None:
    """P5-8 fail-closed parsing. Every Set-Cookie shape the strict RFC 6265
    cookie-name extractor cannot resolve to exactly one token name must refuse
    the store, even under an enabled ignore list.

    p58attrname is the important one: an UNLISTED session cookie whose
    ATTRIBUTES contain the listed name (`Path=/_ga; Domain=_ga`). A substring
    search over the header value, or a parser that reuses the request-Cookie
    grammar (where `;` separates PAIRS rather than attributes), matches `_ga`
    there and stores a real session cookie's response."""
    for marker, why in (
        ("p58noeq", "no '=' at all: not a cookie-pair"),
        ("p58emptyname", "empty cookie name"),
        ("p58attrname", "listed name appears only in the ATTRIBUTES"),
        ("p58quoted", "quoted name is not an RFC 6265 token"),
        ("p58spacedname", "embedded space is not an RFC 6265 token"),
    ):
        uri = f"/scign/{marker}"
        _, b1, h1 = fetch(ng.port, uri)
        assert "x-cache" not in h1, f"{marker}: first read should be a miss"
        _, b2, h2 = fetch(ng.port, uri)
        assert "x-cache" not in h2, \
            (f"{marker} ({why}) must fail closed and refuse the store; got "
             f"X-Cache={h2.get('x-cache')}")
        assert b1 != b2, f"{marker}: both reads should have gone to the origin"


def test_no_cache_cc_private(ng: Nginx) -> None:
    """RFC 9111 floor: Cache-Control: private is not stored in a shared cache."""
    _, b1, h1 = fetch(ng.port, "/cc/ccprivate")
    assert "x-cache" not in h1
    _, b2, h2 = fetch(ng.port, "/cc/ccprivate")
    assert "x-cache" not in h2, "Cache-Control: private must not be cached"
    assert b1 != b2


def test_no_cache_cc_nostore(ng: Nginx) -> None:
    """RFC 9111 floor: Cache-Control: no-store is never stored."""
    _, b1, h1 = fetch(ng.port, "/cc/ccnostore")
    assert "x-cache" not in h1
    _, b2, h2 = fetch(ng.port, "/cc/ccnostore")
    assert "x-cache" not in h2, "Cache-Control: no-store must not be cached"
    assert b1 != b2


def test_no_cache_authorization(ng: Nginx) -> None:
    """RFC 9111 floor: a request carrying Authorization yields a per-user
    response that must not be stored in or served from the shared cache,
    including when an anonymous representation was already primed."""
    hdr = {"Authorization": "Bearer secrettoken"}

    # Prime an anonymous representation first. A store-only Authorization guard
    # misses this case and would replay the anonymous HIT to the credentialed
    # request.
    _, anon, _ = fetch(ng.port, "/c/authreq-primed")
    _, anon_hit, hp = fetch(ng.port, "/c/authreq-primed")
    assert hp.get("x-cache") == "HIT" and anon_hit == anon
    _, auth_body, ha = fetch(ng.port, "/c/authreq-primed", headers=hdr)
    assert "x-cache" not in ha, \
        "Authorization request was served a primed anonymous cache entry"
    assert auth_body != anon, "authorized request did not reach the origin"

    # A cold authorized request must also remain uncacheable.
    _, b1, h1 = fetch(ng.port, "/c/authreq-cold", headers=hdr)
    assert "x-cache" not in h1
    _, b2, h2 = fetch(ng.port, "/c/authreq-cold", headers=hdr)
    assert "x-cache" not in h2, "Authorization request must not be cached"
    assert b1 != b2


def test_serve_authorized_reads_public_anonymous_entry(
        ng: Nginx, origin: Origin) -> None:
    """P3-4: with cache_turbo_serve_authorized on (/sauth/), a credentialed
    request may READ an anonymously-stored entry whose response carried an RFC
    9111 SS3.5 reuse authorisation (`Cache-Control: public` via the ccpublic
    marker). This is the whole point of the row: hit ratio on an API that
    authenticates every call to a shareable public endpoint is exactly zero
    under the default-off LOOKUP refusal.

    Prime ANONYMOUSLY, then read WITH Authorization and require a real HIT.
    The HIT is proved by the origin counter, not by body equality alone: the
    origin body embeds a per-hit counter, so an unchanged origin hit count is
    what distinguishes a cache HIT from a second origin contact that happened
    to look similar."""
    base = origin.hits_for("ccpublic-read")
    p = "/sauth/ccpublic-read"
    _, b1, h1 = fetch(ng.port, p)
    assert "x-cache" not in h1, f"cold anonymous read should MISS, got {h1}"
    assert origin.hits_for("ccpublic-read") - base == 1, origin.hits_for("ccpublic-read") - base

    _, b2, h2 = fetch(ng.port, p, headers={"Authorization": "Bearer tok"})
    assert h2.get("x-cache") == "HIT", (
        "a credentialed request must be served the anonymously-stored public "
        f"entry when serve_authorized is on, got x-cache={h2.get('x-cache')}")
    assert b2 == b1, ("HIT served a different body than the primed entry",
                      b1, b2)
    assert origin.hits_for("ccpublic-read") - base == 1, (
        "the credentialed read must be served from cache, not the origin",
        origin.hits_for("ccpublic-read") - base)


def test_serve_authorized_refuses_non_shareable_entry(
        ng: Nginx, origin: Origin) -> None:
    """P3-4 MANDATORY NEGATIVE CONTROL: a response that is storable but carries
    NO RFC 9111 SS3.5 reuse authorisation (no public / s-maxage /
    must-revalidate -- the plain /sauth/ marker, cacheable only via
    cache_turbo_valid) must still be REFUSED to a credentialed requester, even
    though serve_authorized is on for this location.

    Without the BLOBF_AUTH_SHAREABLE serve gate this would HIT, which is
    exactly the over-relaxation the row must not ship: SS3.5 permits reuse for
    an authenticated request only when the RESPONSE authorised it, not merely
    because the stored copy happens to be anonymous.

    The anonymous prime + anonymous HIT first proves the entry really IS
    stored and serveable -- otherwise the credentialed miss below would pass
    vacuously against an empty cache."""
    base = origin.hits_for("plain-nonshareable")
    p = "/sauth/plain-nonshareable"
    _, b1, h1 = fetch(ng.port, p)
    assert "x-cache" not in h1, f"cold anonymous read should MISS, got {h1}"
    _, b2, h2 = fetch(ng.port, p)
    assert h2.get("x-cache") == "HIT" and b2 == b1, (
        ("the entry must be stored and anonymously serveable, or the "
         "credentialed assertion below proves nothing"), h2)
    assert origin.hits_for("plain-nonshareable") - base == 1, origin.hits_for("plain-nonshareable") - base

    _, b3, h3 = fetch(ng.port, p, headers={"Authorization": "Bearer tok"})
    assert h3.get("x-cache") != "HIT", (
        "a credentialed request was served an entry with NO RFC 9111 SS3.5 "
        "reuse authorisation -- the BLOBF_AUTH_SHAREABLE serve gate failed "
        f"open, x-cache={h3.get('x-cache')}")
    assert b3 != b1, (
        "the credentialed request received the stored non-shareable body",
        b1, b3)
    assert origin.hits_for("plain-nonshareable") - base == 2, (
        "the refused credentialed request must fall through to the origin",
        origin.hits_for("plain-nonshareable") - base)


def test_serve_authorized_never_stores_under_credentials(
        ng: Nginx, origin: Origin) -> None:
    """P3-4 MANDATORY CROSS-PRINCIPAL CONTROL: a response produced FOR a
    credentialed request is never stored, so it can never be served to a
    different principal -- even on a location with serve_authorized on, and
    even when the origin marks it `public`.

    This pins the guarantee the whole relaxation rests on: serve_authorized
    lifts only the LOOKUP gate in access_eligible(). The STORE floor
    (response_policy()'s Authorization arm) is the function's first test,
    ungated by any directive, and ctx->captured -- the sole trigger for the
    body filter's store -- is only set when it returns true.

    Principal A fetches COLD with credentials (nothing cached). If that
    response were stored, principal B (a different token, and then an
    anonymous client) would be served A's bytes. Both must instead reach the
    origin and get their own distinct body."""
    base = origin.hits_for("ccpublic-cold-auth")
    p = "/sauth/ccpublic-cold-auth"
    _, a_body, ha = fetch(ng.port, p, headers={"Authorization": "Bearer AAA"})
    assert "x-cache" not in ha, f"cold credentialed read must MISS, got {ha}"
    assert origin.hits_for("ccpublic-cold-auth") - base == 1, origin.hits_for("ccpublic-cold-auth") - base

    _, b_body, hb = fetch(ng.port, p, headers={"Authorization": "Bearer BBB"})
    assert hb.get("x-cache") != "HIT", (
        "principal B was served a cache HIT on a URL only ever fetched under "
        f"principal A's credentials -- the store floor leaked, x-cache={hb.get('x-cache')}")
    assert b_body != a_body, (
        "principal B received principal A's credentialed response body",
        a_body, b_body)

    _, anon_body, hanon = fetch(ng.port, p)
    assert hanon.get("x-cache") != "HIT", (
        "an anonymous client was served a cache HIT on a URL only ever "
        f"fetched under credentials, x-cache={hanon.get('x-cache')}")
    assert anon_body != a_body, (
        "an anonymous client received a credentialed response body",
        a_body, anon_body)
    assert origin.hits_for("ccpublic-cold-auth") - base == 3, (
        ("every one of the three requests must reach the origin (nothing "
         "was ever stored)"), origin.hits_for("ccpublic-cold-auth") - base)


def test_serve_authorized_off_by_default_still_refuses_lookup(
        ng: Nginx, origin: Origin) -> None:
    """P3-4: the COMPILED-IN DEFAULT. /c/ sets no cache_turbo_serve_authorized
    directive at all, so this exercises the merge default rather than an
    explicit `off` -- a location that opted out explicitly would pass even if
    the default had been flipped to on, so only a directive-free location can
    prove the default is still off.

    Same shape as test_no_cache_authorization's primed arm, kept separate so
    the P3-4 default has its own named guard: prime anonymously, then a
    credentialed request must NOT be served that entry.

    The path carries the `ccpublic` marker DELIBERATELY. Two independent
    guards can refuse a credentialed serve -- this LOOKUP gate, and the
    RFC 9111 SS3.5 BLOBF_AUTH_SHAREABLE gate at the serve chokepoint -- and a
    plain (non-public) entry is refused by the SECOND one no matter what the
    first does. Against such a path this test passes even with the default
    flipped to on, i.e. it would assert nothing: verified by mutation, the row
    SURVIVED. Priming with `public` satisfies the SS3.5 gate, so the lookup
    gate is the only thing left to fail, and the assertion becomes reachable."""
    base = origin.hits_for("p34-default-off-ccpublic")
    p = "/c/p34-default-off-ccpublic"
    _, anon, _ = fetch(ng.port, p)
    _, anon_hit, hp = fetch(ng.port, p)
    assert hp.get("x-cache") == "HIT" and anon_hit == anon, (
        ("the anonymous entry must be primed, or the assertion below is "
         "vacuous"), hp)
    assert origin.hits_for("p34-default-off-ccpublic") - base == 1, origin.hits_for("p34-default-off-ccpublic") - base

    _, auth_body, ha = fetch(ng.port, p, headers={"Authorization": "Bearer x"})
    assert "x-cache" not in ha, (
        "with no cache_turbo_serve_authorized directive the LOOKUP refusal "
        f"must still apply, got x-cache={ha.get('x-cache')}")
    assert auth_body != anon, "the credentialed request did not reach the origin"
    assert origin.hits_for("p34-default-off-ccpublic") - base == 2, origin.hits_for("p34-default-off-ccpublic") - base


def test_default_key_varies_by_host(ng: Nginx) -> None:
    """The default key (no cache_turbo_key) starts with the validated Host:
    the same raw request URI under two Host headers must not collide."""
    s1, b1, h1 = fetch(ng.port, "/dk/hostvary", headers={"Host": "a.example"})
    assert s1 == 200 and "x-cache" not in h1, "first read should be a miss"
    _, b2, h2 = fetch(ng.port, "/dk/hostvary", headers={"Host": "a.example"})
    assert h2.get("x-cache") == "HIT" and b2 == b1, "same Host should HIT"
    _, b3, h3 = fetch(ng.port, "/dk/hostvary", headers={"Host": "b.example"})
    assert "x-cache" not in h3, "different Host must not collide"
    assert b3 != b1, "second Host served the first Host's cached body"


def test_admin_purge_post_with_body(ng: Nginx) -> None:
    """A purge POST carrying a request body must succeed (the handler discards
    the body) — otherwise the unread bytes would desync a keepalive socket."""
    import json
    fetch(ng.port, "/c/bodypurge")                     # miss -> cached
    _, _, h = fetch(ng.port, "/c/bodypurge")
    assert h.get("x-cache") == "HIT", "should be cached before purge"
    req = urllib.request.Request(
        f"http://127.0.0.1:{ng.port}/_cache?key=/c/bodypurge",
        data=b"x" * 256, method="POST",
        headers={"Connection": "close"})
    _bump_conn()
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
        assert r.status == 200, f"purge-with-body status {r.status}"
        assert json.loads(r.read())["purged"] == 1
    _, _, h2 = fetch(ng.port, "/c/bodypurge")
    assert "x-cache" not in h2, "entry should be gone after purge (a MISS)"


def test_default_key_distinguishes_sessionids(ng: Nginx) -> None:
    """CT-AUD31-DEFAULT-KEY regression: the compiled-in key has no directive
    and keeps the raw query. An ALICE response selected by sessionid must never
    be replayed to BOB; each identity still hits its own entry."""
    _, alice, ha = fetch(ng.port, "/dk/session?sessionid=ALICE")
    assert "x-cache" not in ha, "ALICE's first request should MISS"
    _, bob, hb = fetch(ng.port, "/dk/session?sessionid=BOB")
    assert "x-cache" not in hb, \
        ("BOB must not HIT ALICE's default-key entry; "
         f"got X-Cache={hb.get('x-cache')}")
    assert bob != alice, "BOB received ALICE's cached response"
    _, alice2, ha2 = fetch(ng.port, "/dk/session?sessionid=ALICE")
    assert ha2.get("x-cache") == "HIT" and alice2 == alice, \
        "ALICE should HIT only ALICE's own raw-query entry"


def test_default_key_distinguishes_tracking_args(ng: Nginx) -> None:
    """The raw default does not silently normalize tracking parameters: clean
    and utm-tagged URLs occupy distinct entries, and both entries are usable."""
    clean_uri = "/dk/tracking"
    tagged_uri = "/dk/tracking?utm_source=campaign"
    _, clean, hc = fetch(ng.port, clean_uri)
    assert "x-cache" not in hc, "clean URL's first request should MISS"
    _, tagged, ht = fetch(ng.port, tagged_uri)
    assert "x-cache" not in ht, \
        "the default key must not strip utm_source and alias onto the clean URL"
    assert tagged != clean, "tracking URL received the clean URL's cached body"
    _, clean2, hc2 = fetch(ng.port, clean_uri)
    _, tagged2, ht2 = fetch(ng.port, tagged_uri)
    assert hc2.get("x-cache") == "HIT" and clean2 == clean
    assert ht2.get("x-cache") == "HIT" and tagged2 == tagged


def test_explicit_normalized_key_still_aliases_stripped_args(ng: Nginx) -> None:
    """Backward-compatibility control: an explicit normalized key keeps its
    documented strip behaviour for tracking and session-like parameters."""
    _, tracked, ht = fetch(
        ng.port, "/n/explicit-track?utm_source=campaign")
    assert "x-cache" not in ht, "first explicit-normalized request should MISS"
    _, clean, hc = fetch(ng.port, "/n/explicit-track")
    assert hc.get("x-cache") == "HIT" and clean == tracked, \
        "explicit normalized key must still strip tracking arguments"

    _, alice, ha = fetch(ng.port, "/n/explicit-session?sessionid=ALICE")
    assert "x-cache" not in ha, "ALICE's normalized-key request should MISS"
    _, bob, hb = fetch(ng.port, "/n/explicit-session?sessionid=BOB")
    assert hb.get("x-cache") == "HIT" and bob == alice, \
        "explicit normalized key must retain its sessionid-stripping contract"


def test_explicit_normalized_key_is_inherited(ng: Nginx) -> None:
    """A child with no cache_turbo_key inherits its parent's explicit
    normalized expression rather than falling back to the raw built-in key."""
    _, alice, ha = fetch(
        ng.port, "/ninherit/child/session?sessionid=ALICE")
    assert "x-cache" not in ha, "first inherited-key request should MISS"
    _, bob, hb = fetch(
        ng.port, "/ninherit/child/session?sessionid=BOB")
    assert hb.get("x-cache") == "HIT" and bob == alice, \
        "child did not inherit the parent's explicit normalized key"


def test_default_key_admin_purge_reconstruction(ng: Nginx) -> None:
    """Admin ?key= hashes the rendered key verbatim. For the raw built-in
    default, operators reconstruct it as validated Host + raw request URI."""
    import json

    host = "purge.example"
    uri = "/dk/admin-purge?sessionid=ALICE"
    headers = {"Host": host}
    fetch(ng.port, uri, headers=headers)
    _, _, hh = fetch(ng.port, uri, headers=headers)
    assert hh.get("x-cache") == "HIT", "entry should exist before key purge"

    rendered_key = host + uri
    status, body, _ = fetch(
        ng.port, f"/_cache?key={rendered_key}", method="POST")
    assert status == 200, f"raw-default key purge status {status}"
    assert json.loads(body)["purged"] == 1, f"purge count: {body}"

    _, _, hm = fetch(ng.port, uri, headers=headers)
    assert "x-cache" not in hm, \
        "reconstructed Host + raw request URI key did not purge the entry"


def test_r31_normalize_max_args_over_cap_serves_and_keys_consistently(
        ng: Nginx) -> None:
    """R3-1. $cache_turbo_normalized_args sorts kept params with an
    O(n^2) insertion sort, on an EXPLICIT normalized key, BEFORE the cache
    lookup -- so a hit cannot absorb it and `kept` was bounded only by
    r->args.len (~8k):
    4000 params cost ~23 ms of worker CPU per unauthenticated request.
    cache_turbo_normalize_max_args caps it (default 64): above the cap
    normalization is SKIPPED and the RAW arg string is keyed instead.

    /n/ explicitly opts into normalization but carries NO
    cache_turbo_normalize_max_args directive, so this exercises the cap's
    COMPILED-IN default without conflating it with the raw cache-key default.

    ORACLE. "Serves correctly and keys consistently" is true on BOTH the capped
    and the uncapped path, so it is not an oracle: with the cap compiled out
    this test still passed. What only the SKIP path produces is UN-normalized
    keying -- the raw arg string, tracking params and original order intact. So
    the assertions are, at the same over-cap param count:

      * two requests differing ONLY in param ORDER must land in DIFFERENT
        entries (the sort did not run);
      * a request with a built-in-stripped tracking param (utm_source) must
        land in a DIFFERENT entry from the same request without it (the strip
        did not run) -- note the strip happens before the count, so the
        tracking param is present in the raw key but never in `kept`;

    and, below the cap, the mirror-image control: the SAME two comparisons
    collapse onto ONE entry, proving the normalization the skip path drops is
    genuinely there and that these assertions are about the cap, not about
    normalization being broken everywhere.

    Each comparison is a MISS-then-HIT pair, because a single fetch cannot
    distinguish "correctly separate" from "never cached".
    """
    # ---- above the cap (400 kept params, default cap 64): NOT normalized ----
    asc = "&".join(f"p{i:04d}=v{i}" for i in range(1, 401))
    desc = "&".join(f"p{i:04d}=v{i}" for i in range(400, 0, -1))

    s1, b1, h1 = fetch(ng.port, f"/n/r31asc?{asc}")
    assert s1 == 200, f"over-cap request must still be served, got {s1}"
    assert "x-cache" not in h1, "first over-cap request should MISS"
    # keys consistently: the identical request repeats onto the same entry
    _, b1b, h1b = fetch(ng.port, f"/n/r31asc?{asc}")
    assert h1b.get("x-cache") == "HIT" and b1b == b1, \
        "two identical over-cap requests must key the same entry"

    # order-only difference: above the cap the sort is skipped, so this is a
    # DIFFERENT key -> a MISS, and it then caches under its own entry.
    _, b2, h2 = fetch(ng.port, f"/n/r31asc?{desc}")
    assert "x-cache" not in h2, \
        "above the cap the sort is skipped: reordered args must NOT collide"
    assert b2 != b1, "reordered over-cap request served the other entry's body"

    # tracking param above the cap: strip is skipped -> different key.
    _, _, h3 = fetch(ng.port, f"/n/r31asc?utm_source=x&{asc}")
    assert "x-cache" not in h3, \
        "above the cap the strip is skipped: utm_source must NOT collide"

    # ---- below the cap (8 kept params): normalization IS applied ----
    lo_asc = "&".join(f"q{i}=v{i}" for i in range(1, 9))
    lo_desc = "&".join(f"q{i}=v{i}" for i in range(8, 0, -1))

    _, b4, h4 = fetch(ng.port, f"/n/r31lo?{lo_asc}")
    assert "x-cache" not in h4, "first under-cap request should MISS"
    _, b5, h5 = fetch(ng.port, f"/n/r31lo?{lo_desc}")
    assert h5.get("x-cache") == "HIT" and b5 == b4, \
        "under the cap the sort runs: reordered args must share one entry"
    _, b6, h6 = fetch(ng.port, f"/n/r31lo?utm_source=x&{lo_asc}")
    assert h6.get("x-cache") == "HIT" and b6 == b4, \
        "under the cap the strip runs: utm_source must share one entry"


def test_r31_normalize_max_args_config_bounds(ng: Nginx) -> None:
    """R3-1 config-time bound. cache_turbo_normalize_max_args takes exactly one
    numeric argument; ngx_conf_set_num_slot rejects garbage and negatives with
    "invalid number", and the missing/extra-argument arity is rejected by the
    NGX_CONF_TAKE1 mask. 0 (= unlimited) and a plain integer are accepted."""
    # _config_rejects/_config_accepts assert this substring is present in the
    # generated config, so a config reshuffle breaks these loudly.
    anchor = "location /n/ {"

    # Accepted: an explicit cap, and 0 meaning unlimited.
    _config_accepts(ng, "r31-num-ok", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args 8;")
    _config_accepts(ng, "r31-zero-ok", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args 0;")

    # Rejected: non-numeric, negative, no argument, two arguments.
    _config_rejects(ng, "r31-garbage", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args abc;",
                    "invalid number")
    _config_rejects(ng, "r31-negative", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args -1;",
                    "invalid number")
    _config_rejects(ng, "r31-noarg", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args;",
                    "invalid number of arguments")
    _config_rejects(ng, "r31-twoargs", anchor,
                    anchor + "\n            cache_turbo_normalize_max_args 8 9;",
                    "invalid number of arguments")


def test_php_fpm_template_config(ng: Nginx) -> None:
    """HG-PHP-TEMPLATE-LINT: the README PHP-FPM template (extracted between its
    markers) is accepted by `nginx -t` with fastcgi_pass aimed at a stub unix
    socket (nginx -t does not connect). A broken snippet turns this red, so the
    documented template cannot rot. Positive control first (the unmodified
    template passes), then two negative controls: a misspelled directive and a
    dropped `;` inside the template are REJECTED, proving the lint can fail."""
    tpl = php_fpm_template()
    anchor = "cache_turbo_zone name=main 16m;"
    sock = ng.root.parent / "php-fpm-tpl" / "stub.sock"
    stub = "unix:" + str(sock)
    assert "fastcgi_pass  unix:/run/php/app.sock;" in tpl
    assert "listen      80;" in tpl
    # the template's `include fastcgi_params;` resolves next to the nginx.conf
    params = ng.root.parent / "php-fpm-tpl" / "conf" / "fastcgi_params"
    params.parent.mkdir(parents=True, exist_ok=True)
    params.write_text(
        "fastcgi_param  QUERY_STRING       $query_string;\n"
        "fastcgi_param  REQUEST_METHOD     $request_method;\n"
        "fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;\n"
        "fastcgi_param  REQUEST_URI        $request_uri;\n"
        "fastcgi_param  DOCUMENT_ROOT      $document_root;\n"
        "fastcgi_param  SERVER_PROTOCOL    $server_protocol;\n"
        "fastcgi_param  REMOTE_ADDR        $remote_addr;\n", encoding="ascii")

    def render(body: str) -> str:
        # nginx -t really binds `listen` (port 80 is privileged, and a TCP
        # port could collide with the live harness), so aim it at a unix
        # socket beside the stub FPM socket; nothing else is altered.
        return (anchor + "\n    cache_turbo_zone name=ct 16m;\n"
                + body.replace("unix:/run/php/app.sock", stub)
                      .replace("listen      80;",
                               "listen      unix:" + str(sock.parent / "l.sock") + ";"))

    _config_accepts(ng, "php-fpm-tpl", anchor, render(tpl))
    for tag, old, new, want in (
            ("php-fpm-tpl-typo", "cache_turbo_require_header ",
             "cache_turbo_require_headr ", "unknown directive"),
            ("php-fpm-tpl-semi", "fastcgi_param HTTP_PROXY      \"\";",
             "fastcgi_param HTTP_PROXY      \"\"", "fastcgi_param")):
        assert tpl.count(old) == 1, (tag, old)
        (ng.root.parent / tag / "conf").mkdir(parents=True, exist_ok=True)
        (ng.root.parent / tag / "conf" / "fastcgi_params").write_text(
            params.read_text(), encoding="ascii")
        _config_rejects(ng, tag, anchor, render(tpl.replace(old, new)),
                        want)


def test_cache_redirect(ng: Nginx) -> None:
    """v6: a 301 (empty body) is cached and replayed with its Location intact."""
    s1, _, h1 = fetch_raw(ng.port, "/st/redir")
    assert s1 == 301 and "x-cache" not in h1, f"first 301 should miss: {s1} {h1}"
    loc1 = h1.get("location")
    s2, _, h2 = fetch_raw(ng.port, "/st/redir")
    assert s2 == 301 and h2.get("x-cache") == "HIT", \
        f"second 301 should be a HIT: {s2} {h2.get('x-cache')}"
    assert h2.get("location") == loc1, \
        f"Location not preserved on cached 301: {h2.get('location')} vs {loc1}"


def test_cache_negative_404(ng: Nginx) -> None:
    """v6: a 404 is cached (negative caching) — the body is preserved on HIT."""
    s1, b1, h1 = fetch_raw(ng.port, "/st/notfound")
    assert s1 == 404 and "x-cache" not in h1, f"first 404 should miss: {s1}"
    s2, b2, h2 = fetch_raw(ng.port, "/st/notfound")
    assert s2 == 404 and h2.get("x-cache") == "HIT", "second 404 should HIT"
    assert b1 == b2 and b2, f"404 body not preserved: {b1!r} vs {b2!r}"


def test_head_not_stored(ng: Nginx) -> None:
    """v6: a HEAD must never populate the cache as the GET entry — the following
    GET is still a MISS (and then caches normally)."""
    sh, _, hh = fetch_raw(ng.port, "/c/headonly", method="HEAD")
    assert sh == 200, f"HEAD status {sh}"
    assert "x-cache" not in hh, "HEAD should not be served from cache here"
    _, _, h1 = fetch_raw(ng.port, "/c/headonly", method="GET")
    assert "x-cache" not in h1, "GET after HEAD should still be a MISS"
    _, _, h2 = fetch_raw(ng.port, "/c/headonly", method="GET")
    assert h2.get("x-cache") == "HIT", "GET should cache normally after the HEAD"


def test_origin_method_hits_falsifiable(ng: Nginx, origin: Origin) -> None:
    """P5-6-r1a: `hits_for()` sums a Counter keyed on path ONLY, so it cannot
    distinguish a HEAD from a GET to the same path -- any test asserting "this
    HEAD-only URL was never touched by a GET" via `hits_for` would silently
    pass no matter what. This test proves the new `hits_for_method()` accessor
    (method, path)-keyed and does NOT share that blind spot: it demonstrates
    the assertion it exists to make CAN go red.

    It also verifies distinctness AT THE ORIGIN, not just in the client-side
    URL: /c/ and /st/ both `proxy_pass http://.../;` (trailing slash) to the
    SAME origin root, which strips each location's prefix -- so two distinct
    client paths can collapse onto the same origin path. A unique marker
    embedded in the URL tail (surviving the prefix strip either way) is what
    actually proves the origin-side path used by this test is unique."""
    tag = "p56r1a-headonly-marker"
    url = f"/c/{tag}"

    # 1. A HEAD-only fetch must be visible to hits_for_method("HEAD", ...)
    #    and invisible to hits_for_method("GET", ...) -- the assertion this
    #    row exists to make possible.
    s0, _, _ = fetch(ng.port, url, method="HEAD")
    assert s0 == 200, f"HEAD should reach the origin cleanly, got {s0}"
    assert origin.hits_for_method("HEAD", tag) > 0, \
        "hits_for_method('HEAD', ...) must see the HEAD that just landed"
    assert origin.hits_for_method("GET", tag) == 0, \
        "no GET has been issued yet -- hits_for_method('GET', ...) must be 0"

    # 2. Confirm distinctness is established AT THE ORIGIN (not merely in the
    #    client-side URL): the origin must have recorded a path that still
    #    carries the unique tag after nginx's proxy_pass prefix-strip, i.e.
    #    hits_for(tag) (path-only, pre-existing accessor) agrees.
    assert origin.hits_for(tag) == 1, \
        ("origin-side path must carry the unique marker post proxy_pass "
         f"rewrite; hits_for(tag)={origin.hits_for(tag)}")

    # 3. THE FALSIFIABILITY PROOF: point an ordinary GET at the exact same
    #    URL, then re-check the SAME "no GET here" assertion from step 1. A
    #    structurally sound accessor must now flip to a NONZERO count and
    #    fail that assertion -- this is what distinguishes hits_for_method
    #    from the method-blind hits_for, which cannot see a GET at all and so
    #    could never catch this regardless of what actually happened. We
    #    don't re-run the literal `assert ... == 0` (that would just fail the
    #    whole test); instead capture the value and assert on IT going
    #    nonzero. NOTE: in the failing branch below (post_get_count == 0),
    #    the step-1 assertion would still wrongly PASS -- that IS the bug
    #    this row exists to remove, so the failure message must say so
    #    plainly instead of claiming a contradiction ("now False" while the
    #    value is 0).
    fetch(ng.port, url, method="GET")
    post_get_count = origin.hits_for_method("GET", tag)
    assert post_get_count > 0, (
        f"EXPECTED-RED PROOF FAILED: a GET was issued against the HEAD-only "
        f"URL {url!r}, but hits_for_method('GET', {tag!r}) still reports 0 "
        "-- the accessor did not observe the GET, so the 'no GET here' "
        "assertion in step 1 would wrongly keep passing. That is the "
        "method-blindness this row exists to remove."
    )
    assert post_get_count == 1, \
        f"expected exactly one GET recorded, got {post_get_count}"


def test_store_head_populates_head_only_url(ng: Nginx, origin: Origin) -> None:
    """P5-6: with cache_turbo_store_head on, a URL that only ever receives HEAD
    stops being a permanent 100% miss. The first HEAD misses and fires an
    internal warm subrequest (a real GET at the origin); a later HEAD is a HIT.

    The /shoff/ half is the gate-off control: the SAME request sequence against
    the SAME location shape with the directive at its default must NOT produce
    an entry. Without it, a HIT on the second HEAD could not be attributed to
    the directive rather than to some pre-existing behaviour."""
    tag = "p56r2-store-head"

    # --- directive ON ---
    s0, _, h0 = fetch(ng.port, f"/sh/{tag}", method="HEAD")
    assert s0 == 200, f"first HEAD status {s0}"
    assert "x-cache" not in h0, f"first HEAD must miss, got {h0.get('x-cache')}"

    # The warm subrequest is a BACKGROUND subrequest: it completes
    # asynchronously, so poll rather than assuming it has landed.
    assert wait_for(
        lambda: origin.hits_for_method("GET", f"/sh/{tag}") > 0
    ), ("the HEAD miss must have fired a warm subrequest that reaches the "
        "origin as a GET; hits_for_method('GET', ...) stayed 0")

    assert wait_for(
        lambda: fetch(ng.port, f"/sh/{tag}", method="HEAD")[2].get("x-cache")
        == "HIT"
    ), "a later HEAD on the same URL must be served from cache"

    # --- directive OFF (control) ---
    off = "p56r2-store-head-off"
    s1, _, h1 = fetch(ng.port, f"/shoff/{off}", method="HEAD")
    assert s1 == 200, f"control HEAD status {s1}"
    assert "x-cache" not in h1, "control first HEAD must miss"
    time.sleep(0.3)
    assert origin.hits_for_method("GET", f"/shoff/{off}") == 0, (
        "with cache_turbo_store_head off no warm GET may be fired; "
        f"got {origin.hits_for_method('GET', f'/shoff/{off}')}"
    )
    _s2, _, h2 = fetch(ng.port, f"/shoff/{off}", method="HEAD")
    assert h2.get("x-cache") != "HIT", (
        "with the directive off a HEAD-only URL must stay a miss -- a HIT "
        "here means the store happened without the directive"
    )


def test_store_head_fixture_no_method_collapse(
    ng: Nginx, origin: Origin
) -> None:
    """P5-6-r1, HALF TWO: prove the /sh/ fixture does NOT collapse HEAD and GET
    onto the same origin path.

    This is the half that actually failed in cycle 6. The implementation and
    its assertions were not what produced the false green -- the FIXTURE was:
    `/c/` proxy_passes with a TRAILING SLASH, nginx strips the location prefix,
    and so a HEAD to /c/<tag> and a GET to /c2/<tag> (or any other stripping
    location) both arrive at the origin as /<tag>. An entry the test believed
    was HEAD-derived had in fact been stored by a real GET, and every assertion
    downstream was measuring the wrong object.

    DONE CRITERION: a HEAD-only URL is verified NEVER touched by a GET. The
    oracle MUST be hits_for_method() (P5-6-r1a, PR #391); hits_for() is
    method-blind and structurally cannot make this statement -- asserting on it
    would reproduce the false green rather than detect it."""
    tag = "p56r1-no-collapse"
    url = f"/shoff/{tag}"

    # /shoff/ has cache_turbo_store_head OFF, so NOTHING this module does can
    # issue a GET on this path -- no warm subrequest is fired. Any GET the
    # origin records here therefore comes from path collapse, which is exactly
    # what this test is looking for.
    for _ in range(3):
        s0, _, _ = fetch(ng.port, url, method="HEAD")
        assert s0 == 200, f"HEAD status {s0}"

    # 1. The origin saw the HEADs on this exact path -- so the path really is
    #    the one under test and the assertion below is not vacuous on an
    #    empty counter.
    assert origin.hits_for_method("HEAD", url) == 3, (
        f"expected 3 origin HEADs on {url!r}, got "
        f"{origin.hits_for_method('HEAD', url)} -- if this is 0 the origin "
        "never saw this path verbatim and the no-collapse assertion below "
        "would pass vacuously"
    )

    # 2. THE DONE CRITERION: no GET has ever touched this HEAD-only path.
    assert origin.hits_for_method("GET", url) == 0, (
        f"FIXTURE COLLAPSE: a GET reached the HEAD-only origin path {url!r} "
        f"({origin.hits_for_method('GET', url)} recorded). HEAD and GET are "
        "not distinguishable at this origin, so any HEAD-vs-GET assertion "
        "built on this fixture is false green -- the cycle-6 defect."
    )

    # 3. NEGATIVE CONTROL ON THE ORACLE ITSELF: issue a real GET on the same
    #    path and require the counter to move. Without this, assertion 2
    #    proves only that the counter is stuck at zero -- a broken accessor,
    #    a wrong path spelling or a typo'd method string would all satisfy it.
    fetch(ng.port, url, method="GET")
    assert origin.hits_for_method("GET", url) == 1, (
        "ORACLE PROOF FAILED: a GET was issued against "
        f"{url!r} and hits_for_method('GET', ...) still reports "
        f"{origin.hits_for_method('GET', url)} -- assertion 2 above cannot be "
        "trusted, since the counter it reads does not move when the thing it "
        "watches for actually happens."
    )

    # 4. And the HEAD counter did NOT move, confirming the two methods are
    #    accounted separately at the origin rather than summed.
    assert origin.hits_for_method("HEAD", url) == 3, (
        "the GET must not have been recorded as a HEAD; "
        f"hits_for_method('HEAD', {url!r}) = "
        f"{origin.hits_for_method('HEAD', url)}, expected 3"
    )


def test_head_derived_entry_never_served_to_get(
    ng: Nginx, origin: Origin
) -> None:
    """P5-6-r1 -- THE MANDATORY NEGATIVE CONTROL for the serve-side guard.

    THE INVARIANT: a HEAD-derived entry (BLOBF_HEAD_DERIVED, 0x0040) must NEVER
    be served to a GET. The guard lives at the serve chokepoint,
    ngx_http_cache_turbo_serve() in module.c, beside the BLOBF_BREAKER_ONLY /
    BLOBF_AUTH_SHAREABLE / BLOBF_ORIGIN_ENCODED guards.

    ⚠⚠ WHY THIS TEST IS SHAPED THE WAY IT IS. Cycle 6 shipped a full
    implementation of this feature whose serve-side guard was DEAD CODE, and
    both of its tests were FALSE GREEN -- they still passed with the guard
    mutated to `if (0 && ...)`. The root cause was the FIXTURE, not the
    assertions: `/c/` proxy_passes with a TRAILING SLASH, which strips the
    location prefix, so the HEAD-only URL and an ordinary GET collapsed onto
    the same origin path and the entry under test was actually stored by a real
    GET. Two structural properties defend against a repeat:

      1. `/sh/` proxy_passes WITHOUT a trailing slash (see nginx_config.py), so
         the origin sees "/sh/<tag>" verbatim and cannot be reached by any
         other location's traffic.
      2. The oracle is `hits_for_method()` (P5-6-r1a, PR #391), which is keyed
         on (method, path). The older `hits_for()` is METHOD-BLIND and cannot
         distinguish a HEAD from a GET to the same path -- an assertion built
         on it would pass no matter what happened, which is precisely the
         false-green shape.

    The assertion that must go red under the mutation is the x-cache one: with
    the guard compiled out, the stamped entry IS served and the GET reports
    HIT."""
    tag = "p56r1-never-to-get"
    url = f"/sh/{tag}"

    # 1. Establish a head-derived entry, and prove it is head-derived by
    #    construction: the ONLY client request against this URL is a HEAD.
    s0, _, h0 = fetch(ng.port, url, method="HEAD")
    assert s0 == 200, f"HEAD status {s0}"
    assert "x-cache" not in h0, "first HEAD must miss"

    assert wait_for(lambda: fetch(ng.port, url, method="HEAD")[2].get("x-cache")
                    == "HIT"), \
        "the head-derived entry must exist before the GET is issued -- " \
        "without it this test would prove nothing (nothing to refuse)"

    # 2. FIXTURE PROOF, part one: the origin has seen exactly ONE GET on this
    #    path (the warm subrequest), and no GET from any client. Recorded here,
    #    BEFORE the client GET, so step 4 can attribute the increment.
    warm_gets = origin.hits_for_method("GET", url)
    assert warm_gets >= 1, (
        f"expected at least one origin GET on {url!r} (the warm subrequest), "
        f"got {warm_gets}"
    )
    #    Every GET the origin has seen on this path so far is a WARM
    #    subrequest -- no client GET has been issued yet. (More than one is
    #    normal and not a fixture collapse: the HEAD poll above can re-miss
    #    while the first warm is still in flight and fire its own.) Step 4
    #    asserts on the DELTA from this baseline, so the exact number here
    #    does not matter; what matters is that it is fixed before the GET.
    head_hits = origin.hits_for_method("HEAD", url)
    assert head_hits >= 1, (
        f"the origin must have seen the client HEAD on {url!r}; "
        f"hits_for_method('HEAD', ...) = {head_hits}"
    )

    # 3. THE GUARDED ASSERTION. A GET against the head-derived entry must be
    #    REFUSED by the serve chokepoint and go to the origin as a miss.
    #    ⚠ This is the line that must go RED when the guard is mutated to
    #    `if (0 && ...)`: with the guard compiled out the entry is served and
    #    x-cache reads HIT.
    sg, _, hg = fetch(ng.port, url, method="GET")
    assert sg == 200, f"GET status {sg}"
    assert hg.get("x-cache") != "HIT", (
        "INVARIANT VIOLATED: a GET was served from a HEAD-derived entry "
        f"(x-cache={hg.get('x-cache')!r}). BLOBF_HEAD_DERIVED must be refused "
        "at the serve chokepoint for every non-HEAD request."
    )

    # 4. FIXTURE PROOF, part two: the refusal really did reach the origin --
    #    a SECOND GET is now recorded on this exact path. This is what makes
    #    step 3 an observable behaviour rather than merely a missing header:
    #    a response could lack x-cache for other reasons, but only a genuine
    #    pass-through to the origin bumps this counter.
    assert wait_for(
        lambda: origin.hits_for_method("GET", url) > warm_gets
    ), (
        "the refused GET must have gone to the origin; "
        f"hits_for_method('GET', {url!r}) = "
        f"{origin.hits_for_method('GET', url)}, expected > {warm_gets}"
    )

    # 5. And the store performed by that GET replaces the stamped entry with
    #    an ordinary one, so the guard costs at most one extra fetch per URL
    #    rather than pinning it into permanent misses.
    assert wait_for(lambda: fetch(ng.port, url, method="GET")[2].get("x-cache")
                    == "HIT"), \
        "after the refused GET repopulated the entry, a further GET must HIT"


def test_honor_cache_control(ng: Nginx) -> None:
    """v7: with cache_turbo_cache_control honor, the origin's max-age=1 shortens
    the fresh TTL below the configured 60s — so the entry is stale at ~2s.

    TEST-MICROTTL-ORACLE (2026-08-23): the immediate re-read below only proves
    the entry was STORED (accepting HIT or STALE), not that it is still inside
    the 1s fresh window -- the module never promised the two live HTTP round
    trips complete in under 1s, and under ASan multi-worker load they sometimes
    don't (PR #414's run 32620522765). The fresh-vs-stale distinction this test
    exists to make is the deterministic STALE-at-2s check below, which has a
    full 1s of margin over the max-age=1 boundary and needs no race. The same
    relaxation is applied to every sibling TTL-precedence test in this file
    (test_honor_expires_absolute_ttl and the CDN-Cache-Control / Surrogate-
    Control precedence and split-header tests immediately below) since they
    share this exact shape against the same /cc7/ honor location."""
    _, _, h0 = fetch(ng.port, "/cc7/ttl1")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/ttl1")
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache (HIT or a raced STALE), got {h1.get('x-cache')}"
    time.sleep(1.3)                               # past max-age=1 (TTL+0.3), within stale
    _, _, h2 = fetch(ng.port, "/cc7/ttl1")
    assert h2.get("x-cache") == "STALE", \
        ("honor_cache_control: entry should be STALE at 2s (max-age=1 < 60s), "
         f"got {h2.get('x-cache')}")


def test_honor_expires_absolute_ttl(ng: Nginx) -> None:
    """upstream_ttl ladder step 4 (module.c Expires branch): a response with NO
    Cache-Control/CDN-CC/Surrogate-Control, only an absolute Expires ~2s out,
    must derive its fresh TTL from Expires-minus-now — NOT from the configured
    cache_turbo_valid 60s (which would keep it fresh). STALE at ~3.5s (past the
    2s Expires window; wait = TTL + 0.3, T3a) proves the Expires arm set the
    window. The "~3.5s" in the failure text below predates the T3a shortening."""
    _, _, h0 = fetch(ng.port, "/cc7/expabs")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/expabs")
    # TEST-MICROTTL-ORACLE: HIT or a raced STALE both prove storage; see
    # test_honor_cache_control.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(2.3)                               # past the 2s Expires (TTL+0.3)
    _, _, h2 = fetch(ng.port, "/cc7/expabs")
    assert h2.get("x-cache") == "STALE", \
        ("Expires-derived TTL (~2s) must win over cache_turbo_valid 60s: "
         f"entry should be STALE at ~3.5s, got {h2.get('x-cache')}")


def test_cdn_cache_control_ttl_outranks_cache_control(ng: Nginx) -> None:
    """RFC 9213: CDN-Cache-Control sets the shared-cache TTL and must OUTRANK the
    browser-facing Cache-Control. Origin: CC max-age=60, CDN-CC max-age=1 (via the
    /cc7/ honor location). The entry must be STALE at ~2s (the 1s CDN TTL won),
    not fresh (which the 60s CC would give)."""
    _, _, h0 = fetch(ng.port, "/cc7/cdnttl")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/cdnttl")
    # TEST-MICROTTL-ORACLE: HIT or a raced STALE both prove storage; see
    # test_honor_cache_control.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(1.3)                               # past CDN max-age=1 (TTL+0.3), within stale
    _, _, h2 = fetch(ng.port, "/cc7/cdnttl")
    assert h2.get("x-cache") == "STALE", \
        ("CDN-Cache-Control max-age=1 must outrank Cache-Control max-age=60: "
         f"entry should be STALE at 2s, got {h2.get('x-cache')}")


def test_surrogate_control_ttl_outranks_cdn_and_cache_control(ng: Nginx) -> None:
    """RFC 9213: Surrogate-Control (Fastly/Akamai) is the highest-priority TTL
    source, above CDN-Cache-Control and Cache-Control. Origin: SC max-age=1,
    CDN-CC max-age=60, CC max-age=60. STALE at ~2s proves SC's 1s won."""
    _, _, h0 = fetch(ng.port, "/cc7/scttl")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/scttl")
    # TEST-MICROTTL-ORACLE: HIT or a raced STALE both prove storage; see
    # test_honor_cache_control.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(1.3)                               # past SC max-age=1 (TTL+0.3)
    _, _, h2 = fetch(ng.port, "/cc7/scttl")
    assert h2.get("x-cache") == "STALE", \
        ("Surrogate-Control max-age=1 must outrank CDN-CC=60 and CC=60: entry "
         f"should be STALE at 2s, got {h2.get('x-cache')}")


def test_surrogate_control_split_header_ttl(ng: Nginx) -> None:
    """AUD2-CC-TARGETED: Surrogate-Control split across TWO field-lines
    (/cc7/scsplit) -- stale-while-revalidate=30 on the first, max-age=1 on the
    SECOND. header_find() only sees the first occurrence; a single-line TTL
    read would miss max-age entirely and fall through to Cache-Control's 60s,
    caching far longer than Surrogate-Control authorized. STALE at ~2s proves
    the second SC line's max-age=1 won, not CC's 60s."""
    _, _, h0 = fetch(ng.port, "/cc7/scsplit")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/scsplit")
    # TEST-MICROTTL-ORACLE: HIT or a raced STALE both prove storage; see
    # test_honor_cache_control.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(1.3)                               # past SC max-age=1 (2nd line, TTL+0.3)
    _, _, h2 = fetch(ng.port, "/cc7/scsplit")
    assert h2.get("x-cache") == "STALE", \
        ("Surrogate-Control max-age on a later field-line must not be ignored: "
         f"entry should be STALE at 2s (SC max-age=1), got {h2.get('x-cache')} "
         "(a single-line reader would wrongly stay fresh on CC max-age=60)")


def test_cdn_cache_control_split_header_ttl(ng: Nginx) -> None:
    """AUD2-CC-TARGETED: CDN-Cache-Control split across TWO field-lines
    (/cc7/cdnsplit) -- stale-while-revalidate=30 on the first, max-age=1 on the
    SECOND. Same defect as scsplit but for ladder arm 2. STALE at ~2s proves
    the second CDN-CC line's max-age=1 won over Cache-Control's 60s."""
    _, _, h0 = fetch(ng.port, "/cc7/cdnsplit")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/cdnsplit")
    # TEST-MICROTTL-ORACLE: HIT or a raced STALE both prove storage; see
    # test_honor_cache_control.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(1.3)                               # past CDN-CC max-age=1 (2nd line, TTL+0.3)
    _, _, h2 = fetch(ng.port, "/cc7/cdnsplit")
    assert h2.get("x-cache") == "STALE", \
        ("CDN-Cache-Control max-age on a later field-line must not be ignored: "
         f"entry should be STALE at 2s (CDN-CC max-age=1), got "
         f"{h2.get('x-cache')} (a single-line reader would wrongly stay fresh "
         "on CC max-age=60)")


def test_cdn_cache_control_no_store_refuses(ng: Nginx) -> None:
    """RFC 9213: a targeted CDN-Cache-Control: no-store must veto the shared store
    even though plain Cache-Control (max-age=60) would permit it. The /cc7/ honor
    location reads both; the response must never become a HIT."""
    _, _, h0 = fetch(ng.port, "/cc7/cdnnostore")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/cdnnostore")
    assert "x-cache" not in h1, \
        ("CDN-Cache-Control: no-store must refuse the shared store despite "
         f"Cache-Control max-age=60, got X-Cache={h1.get('x-cache')}")


def test_targeted_cache_control_stripped_from_serve(ng: Nginx) -> None:
    """RFC 9213: the shared cache is the intended consumer of CDN-Cache-Control /
    Surrogate-Control, so they must be stripped before store and never replayed to
    a downstream client on a HIT (same as the Age strip). Origin sends both on a
    cacheable response; the cached HIT must carry neither."""
    _, _, h0 = fetch(ng.port, "/cc7/cdnstrip")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc7/cdnstrip")
    assert h1.get("x-cache") == "HIT", f"second should be a HIT, got {h1}"
    assert "cdn-cache-control" not in h1, \
        "CDN-Cache-Control must be stripped from the served HIT"
    assert "surrogate-control" not in h1, \
        "Surrogate-Control must be stripped from the served HIT"


def test_age_header(ng: Nginx) -> None:
    """RFC 9111 5.1: a cache HIT carries an Age header counting seconds since the
    representation was stored. It must grow with wall-clock age."""
    _, _, h0 = fetch(ng.port, "/c/age-test")
    assert "x-cache" not in h0, "first should miss"
    time.sleep(1.2)
    _, _, h1 = fetch(ng.port, "/c/age-test")
    assert h1.get("x-cache") == "HIT", f"second should be a HIT, got {h1}"
    assert "age" in h1, "cache HIT must carry an Age header"
    age = int(h1["age"])
    assert age >= 1, f"Age should be >=1s after a 1.2s wait, got {age}"


def test_must_revalidate_split_header(ng: Nginx) -> None:
    """The second Cache-Control field carries both shared-cache freshness and
    must-revalidate. The first field's max-age=60 must not mask s-maxage=4;
    after four seconds the latter makes the response stale, and
    must-revalidate requires an origin re-fetch rather than stale serving.
    Four seconds also gives the immediate fresh HIT a live round-trip margin.
    """
    _, _, h0 = fetch(ng.port, "/ccsplit/splitmrev")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/ccsplit/splitmrev")
    assert h1.get("x-cache") == "HIT", f"second should be a fresh HIT, got {h1}"
    time.sleep(4.3)                               # past max-age=4 (TTL+0.3)
    _, _, h2 = fetch(ng.port, "/ccsplit/splitmrev")
    assert h2.get("x-cache") != "STALE", \
        ("must-revalidate on a later Cache-Control field-line must NOT be "
         f"ignored, got {h2.get('x-cache')}")
    assert "x-cache" not in h2, \
        "must-revalidate (2nd field-line) should re-fetch from origin once stale"


def test_request_no_cache(ng: Nginx, origin: Origin) -> None:
    """RFC 9111 5.2.1.4: a request Cache-Control: no-cache skips the stored copy
    and revalidates at the origin (the fresh response still refreshes the entry).
    Pragma: no-cache behaves the same."""
    _, b0, _ = fetch(ng.port, "/c/nocache-req")            # miss -> origin
    _, _, h1 = fetch(ng.port, "/c/nocache-req")
    assert h1.get("x-cache") == "HIT", "entry should be primed"
    before = origin.hits
    _, b2, h2 = fetch(ng.port, "/c/nocache-req",
                      headers={"Cache-Control": "no-cache"})
    assert "x-cache" not in h2, \
        f"request no-cache must reach origin, got X-Cache={h2.get('x-cache')}"
    assert origin.hits == before + 1, "request no-cache must consult the origin"
    assert b2 != b0, "no-cache response should be a fresh origin generation"
    _, _, h3 = fetch(ng.port, "/c/nocache-req",
                     headers={"Pragma": "no-cache"})
    assert "x-cache" not in h3, "Pragma: no-cache must also reach the origin"


def test_must_revalidate(ng: Nginx) -> None:
    """RFC 9111: a must-revalidate response is served fresh until its deadline
    then re-fetched — never stale-served. Same setup as /cc7/ (which DOES stale-
    serve), proving the must-revalidate token collapses the stale window.

    TEST-MICROTTL-ORACLE (2026-08-23): the immediate re-read still asserts a
    strict fresh HIT (not "HIT or STALE" like the /cc7/ tests) because a
    must-revalidate entry has no observable STALE state to fall back to --
    past the deadline it collapses straight to an origin revalidate, which is
    indistinguishable from "was never stored" by X-Cache alone. That makes the
    live round trip's own margin the only lever: origin.py widened this
    marker's Cache-Control from max-age=1 to max-age=4 (was flagged racing the
    1s window under ASan multi-worker, e.g. PR #414's run 32620522765 on the
    sibling test_honor_cache_control), giving two quick HTTP round trips ample
    slack to complete before the deadline even under a slow sanitizer build.
    The post-deadline sleep below is widened to match (was 2.0 past max-age=1,
    now 4.3 past max-age=4 per CI-L10d-T3a -- TTL+0.3, enough because staleness
    is `now >= fresh_until` at 1s clock granularity; there is no upper-bound
    risk to overshoot since must-revalidate has no stale window to fall out of
    the far side of)."""
    _, _, h0 = fetch(ng.port, "/mrev/mustrev")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/mrev/mustrev")
    assert h1.get("x-cache") == "HIT", f"second should be a fresh HIT, got {h1}"
    time.sleep(4.3)                               # past max-age=4 (TTL+0.3)
    _, _, h2 = fetch(ng.port, "/mrev/mustrev")
    assert h2.get("x-cache") != "STALE", \
        f"must-revalidate must NOT stale-serve past freshness, got {h2.get('x-cache')}"
    assert "x-cache" not in h2, \
        "must-revalidate should re-fetch from origin once stale"


def test_proxy_revalidate(ng: Nginx) -> None:
    """RFC 9111: proxy-revalidate is the shared-cache synonym of must-revalidate
    and MUST collapse the stale window identically. Exercises the OR-arm of
    response_policy() (the must-revalidate arm) that must-revalidate alone leaves
    uncovered. Same /mrev/ location, "proxyrev" origin arm emits
    "max-age=4, proxy-revalidate" (widened from 1s; see test_must_revalidate's
    TEST-MICROTTL-ORACLE note for why the immediate HIT check needs the extra
    margin here and cannot fall back to accepting STALE)."""
    _, _, h0 = fetch(ng.port, "/mrev/proxyrev")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/mrev/proxyrev")
    assert h1.get("x-cache") == "HIT", f"second should be a fresh HIT, got {h1}"
    time.sleep(4.3)                               # past max-age=4 (TTL+0.3)
    _, _, h2 = fetch(ng.port, "/mrev/proxyrev")
    assert h2.get("x-cache") != "STALE", \
        f"proxy-revalidate must NOT stale-serve past freshness, got {h2.get('x-cache')}"
    assert "x-cache" not in h2, \
        "proxy-revalidate should re-fetch from origin once stale"


def test_precise_maxage_token_parse(ng: Nginx) -> None:
    """Full-token Cache-Control parse: max-age=01000 is 1000s (cacheable), it must
    NOT trip the old substring 'max-age=0' uncacheable check; max-age=0 is still
    refused."""
    _, _, h0 = fetch(ng.port, "/cc/ccpad")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/cc/ccpad")
    assert h1.get("x-cache") == "HIT", \
        f"max-age=01000 must be cacheable (1000s), got X-Cache={h1.get('x-cache')}"

    fetch(ng.port, "/cc/ccmaxage0")                        # prime attempt
    _, _, h2 = fetch(ng.port, "/cc/ccmaxage0")
    assert "x-cache" not in h2, "max-age=0 must not be stored in a shared cache"


def test_ignore_cache_control_overrides_floor(ng: Nginx, origin: Origin) -> None:
    """cache_turbo_cache_control ignore makes the response Cache-Control floor
    a no-op: a max-age=0 response (the ccmaxage0 marker) that /cc/ refuses to
    store is STORED under /ccign/ and served as a HIT at cache_turbo_valid.
    Mirrors nginx `proxy_ignore_headers Cache-Control`. The Set-Cookie floor is
    unaffected (covered by the /cc/ccsetcookie case)."""
    fetch(ng.port, "/ccign/ccmaxage0")                     # prime (miss, stores)
    _, _, h = fetch(ng.port, "/ccign/ccmaxage0")
    assert h.get("x-cache") == "HIT", \
        ("ignore_cache_control must store a max-age=0 response and HIT; got "
         f"X-Cache={h.get('x-cache')}")


def test_ignore_cc_must_revalidate_keeps_stale_window(ng: Nginx,
                                                      origin: Origin) -> None:
    """cache_turbo_cache_control ignore must neutralise the WHOLE response
    Cache-Control, including the must-revalidate token that would otherwise
    collapse the stale window at store. The origin emits
    "max-age=4, must-revalidate" (the shared "mustrev" marker, widened from
    max-age=1 by TEST-MICROTTL-ORACLE for /mrev/'s sake -- irrelevant here
    precisely BECAUSE ignore_cc neutralises the whole header, which is the
    property under test); under /ccignmr/ (ignore_cc on, valid 2s, default
    stale_mult 4 => 8s total serve life = 2s fresh + 6s stale) the entry must
    still be STALE-served at ~4s. Without the fix (must-revalidate parsed despite
    ignore_cc) the serve deadline collapses to the 2s fresh deadline and the 4s
    read is a hard miss to origin. Inverse of test_must_revalidate (the /mrev/
    honor_cc case).

    TEST-MICROTTL-ORACLE (2026-08-23), 13th family member (PR #417 missed
    this one): the immediate re-read below only proves storage, so it accepts
    HIT or a raced STALE like every other sibling in this file. But plain
    relaxation is UNSAFE here on its own -- /ccignmr/ has an 8s ABSOLUTE serve
    life (valid*stale_mult = 2s*4, not fresh + stale on top; see the
    /ccignmr/ fixture comment), and a slow immediate re-read that lands STALE
    eats into that 8s budget before the post-sleep read even starts. A flat
    `sleep(4.0)` after a slow immediate round trip would push the post-sleep
    read toward the far (8s) side of the deadline, trading a near-side flake
    (the old bug) for a far-side one (this read becomes a MISS instead of
    STALE). The fix anchors the sleep to when the entry was actually stored
    (t_store, captured right after the prime fetch returns) instead of to
    when the immediate re-read happens to finish, so the post-sleep read
    always lands at t_store+4s regardless of how long the immediate re-read
    took. elapsed is then asserted to fall strictly inside the documented
    (valid, valid*(stale_mult-1)) band -- 2 < elapsed < 6 -- so a box too slow
    to honor the anchored sleep fails with an explicit timing-precondition
    message instead of masquerading as "window was collapsed"."""
    uri = "/ccignmr/mustrev"
    _, b0, _ = fetch(ng.port, uri)                         # prime (miss, stores)
    t_store = time.monotonic()                             # TTL clock starts here
    _, _, h1 = fetch(ng.port, uri)
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        ("ignore_cc must store the must-revalidate response (HIT or a raced "
         f"STALE both prove storage); got {h1.get('x-cache')}")
    # Anchor to t_store, not to when this immediate read finishes: makes the
    # HIT-or-STALE relaxation above safe against the far (8s) edge -- see the
    # docstring's TEST-MICROTTL-ORACLE note.
    time.sleep(max(0.0, t_store + 4.0 - time.monotonic()))
    elapsed = time.monotonic() - t_store
    valid, stale_mult = 2.0, 4.0
    assert valid < elapsed < valid * (stale_mult - 1), \
        ("TIMING PRECONDITION violated: box too slow to land the anchored "
         f"read inside the documented ({valid}, {valid * (stale_mult - 1)}) "
         f"band -- elapsed={elapsed:.3f}s since store. This is an environment "
         "speed problem, not a module-behaviour failure; do not read the "
         "assertion below as evidence the stale window collapsed.")
    _, b2, h2 = fetch(ng.port, uri)
    assert h2.get("x-cache") == "STALE", \
        ("ignore_cc must keep the stale window (must-revalidate ignored): expected "
         f"STALE at {elapsed:.3f}s, got X-Cache={h2.get('x-cache')} — window was "
         "collapsed")
    # The body, not an origin hit count: a STALE serve may roll the refresh
    # dice and reach the origin in the background before this line runs. Every
    # origin answer is unique, so b0 can only have come from the stored copy.
    assert b2 == b0, "stale serve under ignore_cc did not serve the stored body"


def test_hits_for_exact_beyond_ring_size(ng: Nginx, origin: Origin) -> None:
    """hits_for() must be an EXACT per-path count, not an approximation that
    degrades once a window spans more than 64 origin contacts.

    Origin._paths is a diagnostics-only ring hard-trimmed to the last 64
    entries (do_GET/do_POST: `if len(origin._paths) > 64: del
    origin._paths[:-64]`; do_HEAD counts but does not append) for
    _recent_memo_skips()/the SUITE-1 dump. Before
    hits_for() was backed by a real Counter, it summed that ring directly, so
    any window driving more than 64 TOTAL origin contacts (this path or any
    other -- the ring is global, not per-path) silently undercounted: the
    oldest hits on THIS path fall off the ring the moment other traffic pushes
    the ring past 64 entries.

    This drives 80 direct GETs at the origin on one unique path (bypassing
    nginx entirely -- we're proving a property of the Origin test double
    itself, not the module) inside one window, i.e. 16 more contacts than the
    ring can hold, and asserts the exact delta. Under the old ring-summing
    implementation the delta reads <= 64 (16 short); under the Counter it is
    exactly 80."""
    needle = "hitsforring-" + uuid.uuid4().hex[:8]
    path = f"/{needle}"
    base = origin.hits_for(needle)
    n_contacts = 80
    assert n_contacts > 64, "control requires more contacts than the ring holds"
    # Borrow the delay to zero: 80 serial GETs at the suite's 0.05s baseline
    # would add ~4s to every full-suite run, and nothing here depends on a
    # regeneration window. Restored via reset_delay() in the finally, NOT to a
    # hardcoded 0.0 -- see reset_delay()'s docstring for the SUITE-8 bug that
    # shipped from exactly that mistake.
    origin.delay = 0
    try:
        for _ in range(n_contacts):
            status, _, _ = fetch(origin.port, path)
            assert status == 200, f"origin direct GET failed: status={status}"
    finally:
        origin.reset_delay()
    delta = origin.hits_for(needle) - base
    assert delta == n_contacts, (
        f"hits_for({needle!r}) delta must be exact: expected {n_contacts}, got "
        f"{delta}. A delta <= 64 means hits_for() is summing the trimmed "
        "diagnostics ring instead of a real per-path counter.")


def test_valid_zero_is_forever(ng: Nginx, origin: Origin) -> None:
    """cache_turbo_valid 0 == "cache forever": the stored entry must stay FRESH
    (a HIT), not become instantly stale. Pre-fix a literal 0 fresh TTL made the
    very next request a STALE serve and broke L2; now it resolves to a long
    finite TTL and behaves as a normal long-lived HIT."""
    # Path-scoped, NOT origin.hits: the global counter sees every other test's
    # traffic (and async bg-refresh subrequests) landing between the base capture
    # and the assertion below, which fails an equality bound that has nothing to
    # do with this location. That is a real failure mode, not a hypothetical --
    # it took down the ASan multi-worker arm on 28ae802 (SUITE-3), the slowest arm
    # and so the one with the widest window. Same fix as test_206_never_cached and
    # test_honor_ttl_clamped_to_max directly below.
    #
    # /!\ The needle is in the FILENAME, not the location prefix. /forever/ uses
    # `proxy_pass http://.../;` WITH a trailing slash, so nginx strips the prefix
    # and the origin only ever sees "/forever-f" -- hits_for("/forever/") matches
    # nothing and the assertion fails with the entry behaving perfectly. Same trap
    # as the /l2sie/ fixture (s121). This is why ttlclamp works: its needle is the
    # filename too.
    base = origin.hits_for("forever-f")
    _, b0, h0 = fetch(ng.port, "/forever/forever-f")
    assert "x-cache" not in h0, "first should miss to origin"
    _, b1, h1 = fetch(ng.port, "/forever/forever-f")
    assert h1.get("x-cache") == "HIT", \
        f"valid 0 must serve a FRESH HIT, got X-Cache={h1.get('x-cache')}"
    assert b1 == b0, "HIT served a different body"
    time.sleep(1.3)                               # crosses a 1s tick: a 1s-wrapped TTL would be STALE
    _, b2, h2 = fetch(ng.port, "/forever/forever-f")
    assert h2.get("x-cache") == "HIT", \
        f"valid 0 must still be fresh after a delay, got X-Cache={h2.get('x-cache')}"
    assert b2 == b0, "the 'forever' entry served a different body after the delay"
    assert origin.hits_for("forever-f") == base + 1, \
        "a 'forever' entry must not re-hit the origin while fresh"


def test_honor_ttl_clamped_to_max(ng: Nginx, origin: Origin) -> None:
    """STAB-5 TTL clamp (module.c:4873): honor mode reads an unbounded upstream
    max-age (~3170 years, > TTL_MAX 0xFFFFFFFF). The clamp caps it before the
    uint32 fresh_ttl cast and the stale-window multiply; without the clamp those
    could overflow/wrap the fresh window to a small or instantly-stale value.
    Observable proof: the entry stays a FRESH HIT (no re-hit to origin) rather
    than going stale — a wrapped TTL would surface as a STALE serve here."""
    base = origin.hits_for("ttlclamp")           # path-scoped: immune to bg-refresh noise
    _, _b0, h0 = fetch(ng.port, "/cc7/ttlclamp")
    assert "x-cache" not in h0, "first should miss to origin"
    _, _b1, h1 = fetch(ng.port, "/cc7/ttlclamp")
    assert h1.get("x-cache") == "HIT", \
        f"clamped huge max-age must serve a FRESH HIT, got {h1.get('x-cache')}"
    time.sleep(1.3)                               # crosses a 1s tick: a wrapped TTL would be STALE
    _, _b2, h2 = fetch(ng.port, "/cc7/ttlclamp")
    assert h2.get("x-cache") == "HIT", \
        ("clamped max-age must still be fresh after a delay (no overflow-to-stale), "
         f"got {h2.get('x-cache')}")
    assert origin.hits_for("ttlclamp") == base + 1, \
        "a TTL_MAX-clamped entry must not re-hit the origin while fresh"


def test_vary_encoding_qvalue(ng: Nginx, origin: Origin) -> None:
    """Accept-Encoding is tokenised, not substring-matched: `gzip;q=0` (the client
    REFUSES gzip) must NOT bucket as gzip, while `gzip;q=0.001` still does. Pre-fix
    the substring scan re-keyed a never-gzip client onto a gzip body."""
    # Counted per path, not with origin.hits: a background refresh started by an
    # earlier test's stale read can reach the origin while this test runs.
    base = origin.hits_for("qvalue-enc")
    _, bg, hg = fetch(ng.port, "/ve/qvalue-enc", headers={"Accept-Encoding": "gzip"})
    assert "x-cache" not in hg, "first (gzip) request should miss"
    # gzip;q=0 => client refuses gzip => identity bucket => SEPARATE slot (miss)
    _, bz, hz = fetch(ng.port, "/ve/qvalue-enc",
                      headers={"Accept-Encoding": "gzip;q=0"})
    assert "x-cache" not in hz, \
        f"gzip;q=0 must NOT hit the gzip slot, got X-Cache={hz.get('x-cache')}"
    assert bz != bg, "gzip;q=0 was served the gzip body"
    assert origin.hits_for("qvalue-enc") == base + 2, \
        "gzip and gzip;q=0 should be distinct slots"
    # a positive q (even tiny) is still gzip => HIT the original gzip slot
    _, bq, hq = fetch(ng.port, "/ve/qvalue-enc",
                      headers={"Accept-Encoding": "gzip;q=0.001"})
    assert hq.get("x-cache") == "HIT", \
        f"gzip;q=0.001 must HIT the gzip slot, got X-Cache={hq.get('x-cache')}"
    assert bq == bg, "gzip;q=0.001 should share the gzip slot"
    assert origin.hits_for("qvalue-enc") == base + 2, "gzip;q=0.001 wrongly hit origin"


def test_auto_vary_unknown_axis_uncacheable(ng: Nginx, origin: Origin) -> None:
    """auto-Vary: a response `Vary: Accept-Charset` names an axis the whitelist
    cannot key on (and is not *, Cookie, or Authorization). It must force the
    response uncacheable rather than serve one representation for every value
    (RFC 9110 12.5.5)."""
    base = origin.hits_for("/u?v=cs")
    _, _, h0 = fetch(ng.port, "/av/u?v=cs")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/av/u?v=cs")
    assert "x-cache" not in h1, \
        f"Vary on an un-keyable axis must stay uncacheable, got {h1.get('x-cache')}"
    assert origin.hits_for("/u?v=cs") == base + 2, "un-keyable Vary axis was wrongly cached"


def test_vary_ignore_makes_named_axis_cacheable(ng: Nginx, origin: Origin) -> None:
    """P3-3: `cache_turbo_vary_ignore Accept` drops the Accept token BEFORE
    classify_vary()'s whitelist/unknown-axis check. `Vary: Accept` is a real-
    world killer (very common on APIs/image CDNs) that the built-in whitelist
    has no bit for, so /av/ (no vary_ignore) permanently refuses it -- see
    test_auto_vary_unknown_axis_uncacheable. On /avi/ (vary_ignore Accept) the
    SAME response must become cacheable and serve a HIT on re-fetch."""
    base = origin.hits_for("/u?v=acc")
    _, _, h0 = fetch(ng.port, "/avi/u?v=acc")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/avi/u?v=acc")
    assert h1.get("x-cache") == "HIT", \
        f"vary_ignore Accept should make this cacheable, got {h1.get('x-cache')}"
    assert origin.hits_for("/u?v=acc") == base + 1, \
        "vary_ignore Accept did not actually collapse to one origin hit"


def test_vary_ignore_negative_control_without_directive(ng: Nginx,
                                                          origin: Origin) -> None:
    """P3-3 negative control: the SAME `Vary: Accept` response against /av/
    (identical config MINUS cache_turbo_vary_ignore) must stay uncacheable --
    proving the directive, not something else (a different URL, a different
    origin behaviour), is what changed the outcome in the sibling test."""
    base = origin.hits_for("/u?v=acc")
    _, _, h0 = fetch(ng.port, "/av/u?v=acc")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/av/u?v=acc")
    assert "x-cache" not in h1, \
        f"without vary_ignore, Vary: Accept must stay uncacheable, got {h1.get('x-cache')}"
    assert origin.hits_for("/u?v=acc") == base + 2, \
        "un-keyable Vary: Accept was wrongly cached without the directive"


def test_vary_ignore_axis_excluded_from_variant_key(ng: Nginx,
                                                      origin: Origin) -> None:
    """P3-3: an ignored axis must not enter the variant key. Two requests
    differing ONLY in the ignored header (Accept) must hit the SAME cache
    entry -- i.e. the second request, with a DIFFERENT Accept value, still
    HITs the first request's slot instead of missing to a distinct one."""
    base = origin.hits_for("/u?v=acc&t=key")
    p = "/avi/u?v=acc&t=key"
    _, b1, h1 = fetch(ng.port, p, {"Accept": "text/html"})
    assert "x-cache" not in h1, "first should miss"
    _, b2, h2 = fetch(ng.port, p, {"Accept": "application/json"})
    assert h2.get("x-cache") == "HIT", \
        ("a different Accept value must still hit the SAME slot once the "
         f"axis is ignored, got {h2.get('x-cache')}")
    assert b1 == b2, (("ignored axis leaked into the variant key -- two "
                       "different Accept values produced two different "
                       "bodies"), b1, b2)
    assert origin.hits_for("/u?v=acc&t=key") == base + 1, \
        "ignored Accept axis wrongly caused a second origin hit"


def test_vary_ignore_does_not_disable_other_unknown_axes(ng: Nginx,
                                                           origin: Origin) -> None:
    """P3-3: cache_turbo_vary_ignore Accept must not accidentally disable the
    unknown-axis refusal arm generally -- a DIFFERENT un-whitelisted, non-
    ignored axis (Accept-Charset, same as test_auto_vary_unknown_axis_uncacheable)
    on the SAME /avi/ location must still refuse to cache."""
    base = origin.hits_for("/u?v=cs")
    _, _, h0 = fetch(ng.port, "/avi/u?v=cs")
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, "/avi/u?v=cs")
    assert "x-cache" not in h1, \
        ("vary_ignore Accept must not disable the unknown-axis refusal for "
         f"OTHER un-ignored axes, got {h1.get('x-cache')}")
    assert origin.hits_for("/u?v=cs") == base + 2, \
        "un-keyable, non-ignored Vary axis was wrongly cached on /avi/"


def test_auto_vary_stale_marker_reachable(ng: Nginx, origin: Origin) -> None:
    """auto-Vary: once the variant and its L1 vary marker go stale (but are still
    inside the stale window), a request must still resolve to the variant via the
    stale marker and serve it from cache — not fall back to the base key and miss
    to origin (codex follow-up).

    CT-AVS-STALE-MARKER-TEST-VACUOUS: the axis is User-Agent (v=ua), not
    Accept-Encoding. The origin body here is not pre-encoded, so the AE axis is
    inert (vary.c P1-1): no marker was ever stored and a bare X-Cache check
    passed with the marker gate mutated from stale_until to fresh_until."""
    mob = {"User-Agent": "Mozilla/5.0 (iPhone; CPU) Mobile"}
    p = "/avs1/m?v=ua"
    _, _, h0 = fetch(ng.port, p, headers=mob)
    assert "x-cache" not in h0, "first should miss"
    _, _, h1 = fetch(ng.port, p, headers=mob)
    # TEST-MICROTTL-ORACLE (2026-08-23): HIT or a raced STALE both prove the
    # variant was stored, without racing the 2s fresh window over two live
    # HTTP round trips under a slow sanitizer build; see test_honor_cache_control
    # (policy.py) for the full rationale. The stale-marker-reachability property
    # this test exists to prove is the deterministic post-sleep check below.
    assert h1.get("x-cache") in ("HIT", "STALE"), \
        f"second should be served from cache, got {h1.get('x-cache')}"
    time.sleep(1.3)                          # past the 1s fresh TTL (TTL+0.3), inside stale
    _, _, h2 = fetch(ng.port, p, headers=mob)
    # STALE proves cached delivery; an origin fallback has no cache header.
    # A legitimate background refresh can increment the origin count already.
    assert h2.get("x-cache") == "STALE", \
        ("a stale-but-serveable variant must stay reachable via its stale marker, "
         f"got X-Cache={h2.get('x-cache')} (base-key fallback missed to origin)")


def test_206_never_cached(ng: Nginx, origin: Origin) -> None:
    """206 Partial Content must never be cached: the key carries no Range, so a
    stored partial could be replayed for a different/whole range. Every request
    reaches the origin.

    Uses a unique URL ("partial" substring still triggers the 206 branch) and a
    path-scoped hit count so a prior test's async background_update refresh can
    bump the global origin counter without polluting this exact-count assert
    (the historical CI flake)."""
    url = "/c/partial-206flake"
    base = origin.hits_for("partial-206flake")
    s0, _, h0 = fetch(ng.port, url)
    assert s0 == 206, f"origin should answer 206, got {s0}"
    assert "x-cache" not in h0, "first 206 should miss"
    s1, _, h1 = fetch(ng.port, url)
    assert s1 == 206 and "x-cache" not in h1, \
        f"206 must never be cached, got X-Cache={h1.get('x-cache')}"
    assert origin.hits_for("partial-206flake") == base + 2, \
        "206 was wrongly served from cache"


def test_refuse_partial_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_partial_total rises by exactly one per 206
    response, the same fixture as test_206_never_cached but observing the new
    per-reason counter instead of the store outcome."""
    url = "/c/partial-206ctr"
    r0 = _admin_stat(ng, "refuse_partial")
    s0, _, _ = fetch(ng.port, url)
    assert s0 == 206
    assert _admin_stat(ng, "refuse_partial") - r0 == 1, \
        "refuse_partial_total must rise by 1 for a single 206 response"
    fetch(ng.port, url)
    assert _admin_stat(ng, "refuse_partial") - r0 == 2, \
        "refuse_partial_total must rise once per 206, not just the first"


def test_refuse_head_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_head_total rises once per HEAD request that
    reaches the header filter's capture gate -- HEAD's empty body must never
    overwrite the stored GET entry, so it always trips this counter."""
    url = "/c/headctr"
    r0 = _admin_stat(ng, "refuse_head")
    s0, _, _ = fetch(ng.port, url, method="HEAD")
    assert s0 == 200, f"HEAD should reach the origin cleanly, got {s0}"
    assert _admin_stat(ng, "refuse_head") - r0 == 1, \
        "refuse_head_total must rise by 1 for a single HEAD request"
    # A GET on the SAME url must not itself trip refuse_head -- proves the
    # counter is keyed on the request method, not the URL.
    fetch(ng.port, url)
    assert _admin_stat(ng, "refuse_head") - r0 == 1, \
        "a GET must not bump refuse_head_total"


def test_refuse_set_cookie_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_set_cookie_total rises once per Set-Cookie
    response refused by the store floor -- same fixture as
    test_no_cache_set_cookie, observing the new counter."""
    url = "/cc/setcookiectr"
    r0 = _admin_stat(ng, "refuse_set_cookie")
    fetch(ng.port, url)
    assert _admin_stat(ng, "refuse_set_cookie") - r0 == 1, \
        "refuse_set_cookie_total must rise by 1 for a single Set-Cookie response"
    fetch(ng.port, url)
    assert _admin_stat(ng, "refuse_set_cookie") - r0 == 2, \
        "refuse_set_cookie_total must rise once per refused response"


def test_refuse_cache_control_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_cache_control_total rises once per response
    vetoed by Cache-Control (no-store/no-cache/private/max-age=0/s-maxage=0)
    -- same fixture as test_no_cache_cc_private / test_no_cache_cc_nostore."""
    r0 = _admin_stat(ng, "refuse_cache_control")
    fetch(ng.port, "/cc/ccprivatectr")
    assert _admin_stat(ng, "refuse_cache_control") - r0 == 1, \
        "Cache-Control: private must bump refuse_cache_control_total"
    fetch(ng.port, "/cc/ccnostorectr")
    assert _admin_stat(ng, "refuse_cache_control") - r0 == 2, \
        "Cache-Control: no-store must also bump refuse_cache_control_total"


def test_refuse_authorization_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_authorization_total rises once per request
    that carried Authorization -- same fixture as test_no_cache_authorization.
    Bumped in access_eligible()'s LOOKUP-side gate (access.c), not the header
    filter's response_policy() call: an Authorization request never
    allocates ctx (access_eligible() declines before ctx exists), so the
    header filter bails on ctx==NULL before response_policy()'s own
    AUTHORIZATION reason could ever fire on this path."""
    r0 = _admin_stat(ng, "refuse_authorization")
    fetch(ng.port, "/c/authreq-ctr", headers={"Authorization": "Bearer x"})
    assert _admin_stat(ng, "refuse_authorization") - r0 == 1, \
        "refuse_authorization_total must rise by 1 for a single Authorization request"


def test_refuse_require_header_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_require_header_total rises once per response
    refused by cache_turbo_require_header (absent or non-affirmative) --
    same /gql/ fixture as test_require_header."""
    r0 = _admin_stat(ng, "refuse_require_header")
    # header absent entirely
    fetch(ng.port, "/gql/absentctr")
    assert _admin_stat(ng, "refuse_require_header") - r0 == 1, \
        "an absent require_header must bump refuse_require_header_total"
    # non-affirmative value
    fetch(ng.port, "/gql/noctr", headers={"X-Want-Cacheable": "no"})
    assert _admin_stat(ng, "refuse_require_header") - r0 == 2, \
        "a non-affirmative require_header value must also bump the counter"
    # affirmative value must NOT bump it
    fetch(ng.port, "/gql/okctr", headers={"X-Want-Cacheable": "yes"})
    assert _admin_stat(ng, "refuse_require_header") - r0 == 2, \
        "an affirmative require_header value must not bump refuse_require_header_total"


def test_refuse_encoded_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_encoded_total rises once per response that
    arrives already Content-Encoding'd (origin pre-compression). Uses the
    "precompressed" origin marker added alongside this counter."""
    url = "/c/precompressedctr"
    r0 = _admin_stat(ng, "refuse_encoded")
    s0, _, h0 = fetch(ng.port, url)
    assert s0 == 200 and h0.get("content-encoding") == "gzip", \
        f"origin should answer pre-encoded, got status={s0} headers={h0}"
    assert "x-cache" not in h0, "a pre-encoded response must never be a HIT"
    assert _admin_stat(ng, "refuse_encoded") - r0 == 1, \
        "refuse_encoded_total must rise by 1 for a single pre-encoded response"
    fetch(ng.port, url)
    assert _admin_stat(ng, "refuse_encoded") - r0 == 2, \
        "a pre-encoded response is refused every time, never cached"


def test_refuse_vary_unsafe_counter(ng: Nginx, origin: Origin) -> None:
    """P0-1: cache_turbo_refuse_vary_unsafe_total rises once per response
    whose Vary header names an axis outside the whitelist -- same fixture as
    test_auto_vary_unknown_axis_uncacheable. Does NOT fire for Vary: Cookie /
    Authorization / "*" (see test_refuse_vary_unsafe_excludes_named_vetoes),
    since those are separately attributable causes."""
    r0 = _admin_stat(ng, "refuse_vary_unsafe")
    fetch(ng.port, "/av/unsafectr?v=cs")
    assert _admin_stat(ng, "refuse_vary_unsafe") - r0 == 1, \
        "an un-whitelisted Vary axis must bump refuse_vary_unsafe_total"


def test_refuse_vary_unsafe_excludes_named_vetoes(ng: Nginx,
                                                   origin: Origin) -> None:
    """P0-1: Vary: Cookie / Authorization / "*" are already attributable to a
    NAMED cause elsewhere (the request-side Authorization counter, or -- for
    Cookie/"*" -- they are RFC 9111 floors distinct from 'axis we don't
    recognise'). refuse_vary_unsafe must stay at 0 for these so it measures
    only the genuinely-unknown-axis case test_refuse_vary_unsafe_counter
    drives, not every auto-Vary veto."""
    r0 = _admin_stat(ng, "refuse_vary_unsafe")
    fetch(ng.port, "/av/starctr?v=star")
    fetch(ng.port, "/av/cookiectr?v=ck")
    assert _admin_stat(ng, "refuse_vary_unsafe") - r0 == 0, \
        "Vary: * / Cookie must not bump refuse_vary_unsafe_total (named vetoes)"


def test_range_hit_matches_miss(ng: Nginx, origin: Origin) -> None:
    """AUD-RANGE1: r->allow_ranges was never set on the restore/HIT path, so a
    Range request against a cached (<= max_size) entry silently fell back to a
    full 200 instead of the 206 a MISS to the same Range-capable origin
    returns. Warm one URL (plain GET, MISS, stores), then Range-GET it (HIT)
    and compare against Range-GET-ing a NEVER-cached URL (a fresh MISS that
    reaches the Range-capable origin directly) -- status, Content-Range and
    body bytes must match."""
    range_hdr = {"Range": "bytes=0-99"}

    # MISS reference: a URL never requested before, fetched WITH the Range
    # header. cache-turbo has nothing cached for it, so this reaches the
    # Range-capable origin directly and its 206 is relayed verbatim.
    s_miss, b_miss, h_miss = fetch_raw(ng.port, "/range/rngsrc-miss",
                                       headers=range_hdr)
    assert s_miss == 206, f"MISS with Range should be 206, got {s_miss}"
    assert "x-cache" not in h_miss, f"reference fetch should not HIT: {h_miss}"
    assert h_miss.get("content-range"), "MISS 206 must carry Content-Range"

    # Warm a SEPARATE url with a plain GET (no Range) so it gets cached as a
    # normal 200, Accept-Ranges: bytes included (the origin always sends it).
    s0, _, h0 = fetch_raw(ng.port, "/range/rngsrc-warm")
    assert s0 == 200 and "x-cache" not in h0, f"prime should miss: {s0} {h0}"
    assert h0.get("accept-ranges") == "bytes", \
        f"origin should advertise Accept-Ranges: {h0}"

    # Now Range-GET the warmed URL: cache-turbo serves it from cache (HIT).
    s_hit, b_hit, h_hit = fetch_raw(ng.port, "/range/rngsrc-warm",
                                    headers=range_hdr)
    assert h_hit.get("x-cache") == "HIT", f"second fetch should HIT: {h_hit}"
    assert s_hit == 206, (
        f"a Range request against a cache-turbo HIT must answer 206 like a "
        f"MISS does, got {s_hit} (Accept-Ranges was replayed but the range "
        f"was not honoured)")
    assert s_hit == s_miss, f"HIT status {s_hit} != MISS status {s_miss}"
    assert h_hit.get("content-range") == h_miss.get("content-range"), (
        f"HIT Content-Range {h_hit.get('content-range')!r} != "
        f"MISS Content-Range {h_miss.get('content-range')!r}")
    assert b_hit == b_miss, \
        f"HIT partial body {b_hit!r} != MISS partial body {b_miss!r}"
    assert len(b_hit) == 100, f"bytes=0-99 should be 100 bytes, got {len(b_hit)}"


def test_range_suffix_hit_matches_miss(ng: Nginx, origin: Origin) -> None:
    """AUD-RANGE1, suffix form. test_range_hit_matches_miss covers only the
    prefix form (bytes=0-99). A suffix range (bytes=-N = the LAST N bytes) takes
    a different path through core's range parser, and the module's allow_ranges
    permit at module.c:6563 is what lets core answer it at all on a HIT. Same
    HIT-must-equal-MISS oracle: warm one URL with a plain GET, then suffix-Range
    it (HIT) and compare against suffix-Range-ing a never-cached URL (MISS).

    The comparison is against a MISS rather than a hardcoded expectation on
    purpose -- it pins HIT to whatever core+origin genuinely do for a suffix
    range, so this cannot pass by both paths being wrong the same way."""
    range_hdr = {"Range": "bytes=-50"}

    s_miss, b_miss, h_miss = fetch_raw(ng.port, "/range/rngsrc-sfxmiss",
                                       headers=range_hdr)
    assert s_miss == 206, f"MISS with suffix Range should be 206, got {s_miss}"
    assert "x-cache" not in h_miss, f"reference fetch should not HIT: {h_miss}"

    s0, _, h0 = fetch_raw(ng.port, "/range/rngsrc-sfxwarm")
    assert s0 == 200 and "x-cache" not in h0, f"prime should miss: {s0} {h0}"

    s_hit, b_hit, h_hit = fetch_raw(ng.port, "/range/rngsrc-sfxwarm",
                                    headers=range_hdr)
    assert h_hit.get("x-cache") == "HIT", f"second fetch should HIT: {h_hit}"
    assert s_hit == 206, (
        f"a suffix Range against a HIT must answer 206 like a MISS does, "
        f"got {s_hit}")
    assert h_hit.get("content-range") == h_miss.get("content-range"), (
        f"HIT Content-Range {h_hit.get('content-range')!r} != "
        f"MISS Content-Range {h_miss.get('content-range')!r}")
    assert b_hit == b_miss, \
        f"HIT suffix body {b_hit!r} != MISS suffix body {b_miss!r}"
    # The LAST 50 bytes, not the first 50: a mis-sliced suffix that still
    # returned 50 bytes would pass a length-only assert.
    assert len(b_hit) == 50, f"bytes=-50 should be 50 bytes, got {len(b_hit)}"
    assert h_hit.get("content-range") == "bytes 150-199/200", (
        f"bytes=-50 of a 200-byte body is 150-199, got "
        f"{h_hit.get('content-range')!r}")


def test_range_unsatisfiable_hit_matches_miss(ng: Nginx,
                                              origin: Origin) -> None:
    """A Range wholly past the end of a cached body must be refused with a real
    416 response.

    Found a live defect. ngx_http_cache_turbo_serve() did:

        if (ngx_http_send_header(r) != NGX_OK) { return NGX_ERROR; }

    but a header filter may return a STATUS CODE, not just NGX_OK/NGX_ERROR:
    ngx_http_range_header_filter answers an unsatisfiable Range with
    NGX_HTTP_RANGE_NOT_SATISFIABLE (416), expecting the caller to finalize it
    into a 416. Collapsing that into NGX_ERROR produced
    ngx_http_finalize_request(r, -1) -- observed as the connection being CLOSED
    WITH NO RESPONSE AT ALL, while the same request against a MISS answered
    normally. Fixed to mirror the core contract in ngx_http_upstream.c
    (`rc == NGX_ERROR || rc > NGX_OK` -> finalize with rc).

    ⚠ This does NOT compare HIT against MISS, unlike its sibling Range tests.
    The test origin ignores an unsatisfiable Range and answers 200 with the full
    body, so a MISS here is a FIXTURE artifact, not the contract -- asserting
    HIT == MISS would pin the module to the stub origin's behaviour. 416 is
    asserted directly because it is what RFC 9110 6.5.4 requires and what core
    produces once the return value is honoured."""
    # The rngsrc body is 200 bytes, so bytes=500-599 cannot be satisfied.
    range_hdr = {"Range": "bytes=500-599"}

    s0, _, h0 = fetch_raw(ng.port, "/range/rngsrc-unsatwarm")
    assert s0 == 200 and "x-cache" not in h0, f"prime should miss: {s0} {h0}"

    s_hit, b_hit, _ = fetch_raw(ng.port, "/range/rngsrc-unsatwarm",
                                headers=range_hdr)
    assert s_hit == 416, (
        f"an unsatisfiable Range against a cached entry must answer 416, got "
        f"{s_hit} (before the send_header fix this was not a wrong status but "
        f"NO RESPONSE -- the connection was closed mid-request)")
    assert "200" not in b_hit[:200] or "416" in b_hit, \
        f"416 body should be the range-not-satisfiable page, got {b_hit[:120]!r}"

    # The entry must still be intact and servable after the refusal: a 416 is a
    # client error, not a reason to drop or poison the cached representation.
    s_after, b_after, h_after = fetch_raw(ng.port, "/range/rngsrc-unsatwarm")
    assert s_after == 200 and h_after.get("x-cache") == "HIT", \
        f"the cached entry must survive a 416, got {s_after} {h_after}"
    assert len(b_after) == 200, \
        f"the cached body must be intact after a 416, got {len(b_after)} bytes"


def test_range_not_offered_on_304(ng: Nginx, origin: Origin) -> None:
    """AUD-RANGE1, the exclusion. module.c:6563 sets r->allow_ranges only for a
    200 serve with a known length, deliberately NOT for the conditional-304
    branch immediately above it (a 304 has no body to range over, and
    header_only is already set). Nothing asserted that exclusion, so a future
    edit moving the permit above the 304 branch would be silent.

    A 304 carrying Accept-Ranges would invite a client to issue a Range request
    against a representation this response never delivered."""
    # The rngcond marker makes the Range-capable origin branch emit an ETag, so
    # this one key is both range-capable and revalidatable.
    url = "/range/rngsrc-rngcond-k1"
    s0, _, h0 = fetch_raw(ng.port, url)
    assert s0 == 200 and "x-cache" not in h0, f"prime should miss: {s0} {h0}"
    etag = h0.get("etag")
    assert etag == '"rngetag"', (
        f"fixture is wrong, not the module: rngcond must emit an ETag, got "
        f"{etag!r}")

    # Positive half first, and it must depend on the PERMIT, not on the blob.
    # Accept-Ranges is replayed from the stored headers (the origin sent it), so
    # asserting that header would pass even with module.c:6563 deleted --
    # measured: it survived that exact mutation. Issuing a real Range and
    # requiring 206 is what the permit actually gates.
    s_hit, b_hit, h_hit = fetch_raw(ng.port, url,
                                    headers={"Range": "bytes=0-9"})
    assert h_hit.get("x-cache") == "HIT", f"ranged fetch should HIT: {h_hit}"
    assert s_hit == 206, (
        f"a cached 200 must be range-servable (the permit at module.c:6563), "
        f"got {s_hit}")
    assert len(b_hit) == 10, f"bytes=0-9 should be 10 bytes, got {len(b_hit)}"

    s304, b304, h304 = fetch_raw(ng.port, url,
                                 headers={"If-None-Match": etag})
    assert s304 == 304, f"conditional against a HIT should be 304, got {s304}"
    assert b304 == "", f"a 304 must carry no body, got {b304!r}"
    assert "content-range" not in h304, \
        f"a 304 must never carry Content-Range: {h304}"


def test_range_on_sie_serve(ng: Nginx, origin: Origin) -> None:
    """AUD-RANGE1 on the STALE-IF-ERROR path. r->allow_ranges is set inside
    ngx_http_cache_turbo_restore_response() (module.c:6563), and
    sie_rewrite() (module.c:7104) calls that same function to replay a snapshot
    when the origin errors -- so a serve-on-error response is range-capable by
    construction. Only the live-HIT path was ever tested.

    This matters because sie_rewrite() rebuilds headers_out from scratch
    (ngx_list_init at module.c:7090). A future change to that rebuild that
    dropped Accept-Ranges, or that reordered the restore so the permit no longer
    ran, would regress Range on exactly the path a client is most likely to be
    retrying against.

    Fixture: /rangesie/ keys carry both the rngsrc marker (Range-capable body)
    and the rngsie marker (stale-if-error=30), so the entry can fully expire and
    still be replayed when the origin then 5xxs."""
    url = "/rangesie/rngsrc-rngsie-k1"
    range_hdr = {"Range": "bytes=0-99"}

    s0, _, h0 = fetch_raw(ng.port, url)
    assert s0 == 200 and "x-cache" not in h0, f"prime failed: {s0} {h0}"

    time.sleep(1.3)     # past fresh (1s), stale_mult 1 -> 1s window
    origin.fail = True
    try:
        s, b, h = fetch_raw(ng.port, url, headers=range_hdr)
        assert h.get("x-cache") == "STALE-IF-ERROR", (
            f"expected a serve-on-error replay, got x-cache={h.get('x-cache')} "
            f"status={s} (the fixture, not the Range, is wrong)")
        assert s == 206, (
            f"a Range against a STALE-IF-ERROR serve must answer 206 like a "
            f"HIT does, got {s} -- the client asked for a slice and got the "
            f"whole body")
        assert h.get("content-range") == "bytes 0-99/200", (
            f"Content-Range on the SIE serve is {h.get('content-range')!r}, "
            f"expected bytes 0-99/200")
        assert len(b) == 100, f"bytes=0-99 should be 100 bytes, got {len(b)}"
        assert b == "R" * 100, \
            f"the SIE serve returned the wrong 100 bytes: {b!r}"
    finally:
        origin.fail = False
        drain_origin(origin)


def _page_precondition_status(fields: dict[str, str | None]) -> int:
    match = fields["If-Match"]
    if match is not None:
        tags = [part.strip(" \t") for part in match.split(",")]
        return 200 if match == "*" or '"t"' in tags else 412
    unmodified = fields["If-Unmodified-Since"]
    if unmodified is not None:
        try:
            date = email.utils.parsedate_to_datetime(unmodified)
            if date.tzinfo is None:
                date = date.replace(tzinfo=datetime.timezone.utc)
            if date < email.utils.parsedate_to_datetime(_VF_DATE):
                return 412
        except (TypeError, ValueError):
            pass
    return 200


class _PageOrigin:
    """/p<n> serves n distinct bytes; /cc?<value> sends it as Cache-Control.
    `mode` makes it fail: "503" answers an error page, "drop" hangs up; "404"
    is a page with that status. `headers` go on every page, `error_headers` on
    the 503; `by_path` adds headers to one path. A request with the page's own
    ETag gets a 304. `body_delay` is a pause in the middle of the body. A path
    in `hold` gets every answer after its first only once its event is set."""

    def __init__(self, port: int, *, fastcgi: bool = False) -> None:
        import collections
        import http.server
        import threading
        import urllib.parse

        self.hits = collections.Counter()
        self.mode = ""
        self.headers: dict[str, str] | list[tuple[str, str]] = {}
        self.error_headers: list[tuple[str, str]] = []
        self.by_path: dict[str, dict[str, str]] = {}
        self.not_modified = collections.Counter()
        self.preconditions = False
        self.requests = collections.defaultdict(list)
        self.statuses = collections.defaultdict(list)
        self.body_delay = 0.0
        self.hold: dict[str, threading.Event] = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def send_response(self, code, message=None):
                outer.statuses[self.path].append(code)
                super().send_response(code, message)

            def do_HEAD(self) -> None:
                self.do_GET()

            def do_GET(self) -> None:
                fields = {
                    name: self.headers.get(name)
                    for name in ("If-Match", "If-Unmodified-Since")
                }
                outer.requests[self.path].append((self.command, fields))
                outer.hits[self.path] += 1
                if outer.mode == "drop":
                    self.close_connection = True
                    return
                if outer.hits[self.path] > 1 and self.path in outer.hold:
                    outer.hold[self.path].wait(HTTP_TIMEOUT)
                status = 404 if outer.mode == "404" else 200
                more = outer.by_path.get(self.path, {})
                extra = (list((outer.headers | more).items())
                         if isinstance(outer.headers, dict)
                         else [*outer.headers, *more.items()])
                if outer.preconditions and status == 200:
                    status = _page_precondition_status(fields)
                tag = self.headers.get("If-None-Match")
                if outer.mode == "503":
                    status, extra, body = 503, outer.error_headers, b"x" * 5000
                elif status == 200 and tag and ("ETag", tag) in extra:
                    outer.not_modified[self.path] += 1
                    self.send_response(304)
                    for name, value in extra:
                        self.send_header(name, value)
                    self.end_headers()
                    return
                elif self.path.startswith("/cc"):
                    name, _, value = self.path.partition("?")[2].partition("=")
                    extra = [(name, urllib.parse.unquote(value))]
                    body = b"cc"
                elif self.path == "/probe":
                    body = b"ok"
                else:
                    body = _page(int(self.path.split("/p")[1].split("-")[0]))
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                for name, value in extra:
                    self.send_header(name, value)
                self.end_headers()
                if self.command == "HEAD":
                    return
                if outer.body_delay:
                    half = len(body) // 2
                    self.wfile.write(body[:half])
                    time.sleep(outer.body_delay)
                    body = body[half:]
                self.wfile.write(body)

        if fastcgi:
            self.server = self._fastcgi_server(port)
        else:
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _fastcgi_server(self, port):
        """One loopback responder for bodyless GET and HEAD fixture requests."""
        outer = self
        record = struct.Struct("!BBHHBB")

        class Server(socketserver.TCPServer):
            allow_reuse_address = True

        class Handler(socketserver.StreamRequestHandler):
            def _params(self):
                data = bytearray()
                while True:
                    version, kind, rid, size, padding, _ = record.unpack(
                        self.rfile.read(record.size))
                    assert version == rid == 1
                    body = self.rfile.read(size)
                    assert len(body) == size and len(self.rfile.read(padding)) == padding
                    if kind == 5:  # FCGI_STDIN is empty for both methods.
                        assert not body
                        break
                    if kind == 4:  # FCGI_PARAMS, including the empty end record.
                        data.extend(body)
                        assert len(data) <= 4096
                    else:
                        assert kind == 1  # FCGI_BEGIN_REQUEST
                params = {}
                offset = 0
                while offset < len(data):
                    name_len, value_len = data[offset:offset + 2]
                    assert name_len < 128 and value_len < 128, "fixture uses short parameters"
                    start = offset + 2
                    value = start + name_len
                    offset = value + value_len
                    assert offset <= len(data)
                    params[data[start:value].decode("ascii")] = data[value:offset].decode("latin-1")
                return params

            def handle(self):
                self.request.settimeout(HTTP_TIMEOUT)
                params = self._params()
                method, path = params["REQUEST_METHOD"], params["REQUEST_URI"]
                assert method in ("GET", "HEAD")
                fields = {name: params.get("HTTP_" + name.upper().replace("-", "_"))
                          for name in ("If-Match", "If-Unmodified-Since")}
                status = _page_precondition_status(fields)
                outer.hits[path] += 1
                outer.requests[path].append((method, fields))
                outer.statuses[path].append(status)
                status_text = "200 OK" if status == 200 else "412 Precondition Failed"
                header = (f"Status: {status_text}\r\nContent-Type: text/plain\r\n"
                          f"Content-Length: 200\r\nETag: \"t\"\r\n"
                          f"Last-Modified: {_VF_DATE}\r\n\r\n")
                response = header.encode("ascii") + (_page(200) if method == "GET" else b"")
                self.wfile.write(record.pack(1, 6, 1, len(response), 0, 0) + response)
                self.wfile.write(record.pack(1, 6, 1, 0, 0, 0))
                self.wfile.write(record.pack(1, 3, 1, 8, 0, 0) + bytes(8))

        return Server(("127.0.0.1", port), Handler)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _page(size: int) -> bytes:
    """No 8-byte window repeats, so a slice from the wrong offset differs."""
    return b"".join(b"%07d." % i for i in range(size // 8 + 1))[:size]


@contextlib.contextmanager
def _page_node(ng: Nginx, location: str, redis_port: int | None = None,
               more: dict[str, str] | None = None, http_extra=None, enabled=True,
               *, fastcgi=False):
    """Two private one-worker nginx nodes in front of one _PageOrigin. Yields
    (origin, port_a, port_b, root_a). Same config on each, own zone, so b
    fills from L2 what a stored. `more` maps a location name to what it has
    on top of `location`. `http_extra(root)` supplies per-node HTTP directives."""
    import pathlib
    import tempfile

    from areas.admin import _stop_admin_server, _wf_start

    ports = [ng.port + PORT_OFFSETS[k]
             for k in ("range_node_a", "range_node_b")]
    origin_port = ng.port + PORT_OFFSETS["range_origin"]
    if fastcgi:
        upstream = ("fastcgi_param REQUEST_METHOD $request_method; "
                    "fastcgi_param REQUEST_URI $request_uri; "
                    f"fastcgi_pass 127.0.0.1:{origin_port};")
    else:
        upstream = f"proxy_pass http://127.0.0.1:{origin_port};"
    load = f"load_module {ng.module};\n" if ng.module else ""
    l2 = (f"cache_turbo_redis 127.0.0.1:{redis_port} prefix=rng:;\n"
          if redis_port else "")
    with tempfile.TemporaryDirectory(prefix="ct-page-") as directory, \
            contextlib.ExitStack() as cleanup:
        base = pathlib.Path(directory)
        base.chmod(0o755)
        origin = _PageOrigin(origin_port, fastcgi=fastcgi)
        cleanup.callback(origin.close)
        roots = []
        for name, port in zip(("a", "b"), ports, strict=True):
            root = base / name
            root.mkdir(mode=0o755)
            roots.append(root)
            places = "".join(f"""
        location {where} {{
            cache_turbo {f"z{name}" if enabled else "off"};
            cache_turbo_key $request_uri;
            {l2}{location}
            {extra}
            {upstream}
        }}""" for where, extra in ({"/": ""} | (more or {})).items())
            conf = f"""{load}pid {root}/nginx.pid;
daemon off;
worker_processes 1;
error_log {root}/error.log debug;
events {{}}
http {{
    access_log off;
    cache_turbo_zone name=z{name} 16m;
    {http_extra(root) if http_extra else ""}
    server {{
        listen 127.0.0.1:{port};{places}
        location = /_cache {{
            cache_turbo_admin z{name};
        }}
    }}
}}
"""
            cleanup.callback(_stop_admin_server,
                             _wf_start(ng, root, conf, port))
        yield origin, ports[0], ports[1], roots[0]


def _range_get(port: int, path: str, value: str | None = None):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT)
    try:
        conn.request("GET", path, headers={"Range": value} if value else {})
        resp = conn.getresponse()
        return (resp.status, resp.read(),
                {k.lower(): v for k, v in resp.getheaders()})
    finally:
        conn.close()


def _assert_refused_keepalive(port: int, path: str, page: bytes,
                              what: str) -> None:
    """A range past the page is a framed 416, and the same connection then
    serves the next request."""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT)
    try:
        conn.connect()
        sock = conn.sock
        past = {"Range": "bytes=80000-80001"}
        for method, headers in (("GET", past), ("HEAD", past), ("GET", {})):
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            got = {k.lower(): v for k, v in resp.getheaders()}
            seen = f"{what} {method} {headers}: {resp.status} {got}"
            assert got.get("x-cache") == "STALE-IF-ERROR", seen
            if headers:
                assert resp.status == 416, seen
                assert got.get("content-range") == f"bytes */{len(page)}", seen
                assert (got.get("content-length"), body) == ("0", b""), seen
            else:
                assert (resp.status, body) == (200, page), seen
            assert conn.sock is sock, f"{seen}: connection not kept"
    finally:
        conn.close()


def _assert_parts(reply, page: bytes, spans, what: str) -> None:
    """A multipart/byteranges reply carrying exactly page[a:b+1] per span."""
    status, body, headers = reply
    assert status == 206, f"{what}: {status}"
    kind, _, boundary = headers["content-type"].partition("; boundary=")
    assert kind == "multipart/byteranges", f"{what}: {headers}"
    want = b"".join(
        b"\r\n--%s\r\nContent-Type: text/plain\r\n"
        b"Content-Range: bytes %d-%d/%d\r\n\r\n%s"
        % (boundary.encode(), a, b, len(page), page[a:b + 1])
        for a, b in spans) + b"\r\n--%s--\r\n" % boundary.encode()
    assert body == want, f"{what}: wrong multipart body ({len(body)} bytes)"


def _range_cases(size: int):
    yield "bytes=0-3,5-", ((0, 3), (5, size - 1))
    yield ("bytes=10-19,32760-32767,-8",
           ((10, 19), (32760, 32767), (size - 8, size - 1)))


def _check_ranges(port: int, path: str, size: int, state: str) -> None:
    page = _page(size)
    for value, spans in _range_cases(size):
        reply = _range_get(port, path, value)
        assert reply[2].get("x-cache") == state, f"{path}: {reply[2]}"
        _assert_parts(reply, page, spans, f"{state} {size} {value}")
    status, body, _ = _range_get(port, path, "bytes=5-")
    assert (status, body) == (206, page[5:]), f"{state} {size} one range"
    status, body, _ = _range_get(port, path, "bytes=80000-80001")
    assert status == 416, f"{state} {size} unsatisfiable: {status}"
    status, body, _ = _range_get(port, path)
    assert (status, body) == (200, page), f"{state} {size} no range: {status}"


def test_range_multipart_pages(ng: Nginx) -> None:
    """Several ranges on a HIT and a STALE page larger than one 32 KB buffer
    answer 206; a request without them still leaves in 32 KB buffers."""
    import subprocess

    with _page_node(ng, "cache_turbo_valid 3s;\n"
                        "cache_turbo_stale_mult 8;\n"
                        "cache_turbo_breaker off;") as node:
        origin, port, _, root = node
        sizes = (32768, 32769, 70000)
        for size in sizes:
            _range_get(port, f"/p{size}")
            _check_ranges(port, f"/p{size}", size, "HIT")

        built = subprocess.run([str(ng.binary), "-V"], capture_output=True,
                               text=True).stderr
        if "--with-debug" in built:
            log = root / "error.log"
            start = log.stat().st_size
            assert _range_get(port, "/p70000")[1] == _page(70000)
            text = log.read_bytes()[start:]
            assert text.count(b"size: 32768 file") == 2, \
                "a plain HIT must leave in 32 KB buffers"

        time.sleep(4.5)
        origin.mode = "503"
        for size in sizes:
            _check_ranges(port, f"/p{size}", size, "STALE")


def test_range_multipart_l2_fill(ng: Nginx, redis: RedisServer) -> None:
    """The same on pages filled from L2: node b's zone has never seen them."""
    with _page_node(ng, "cache_turbo_valid 60s;", redis.port) as node:
        origin, a, b, _ = node
        for n, size in enumerate((32768, 32769, 70000)):
            for k, (value, spans) in enumerate(_range_cases(size)):
                path = f"/p{size}-{n}{k}"
                key = l2_key(path, prefix="rng:")
                _range_get(a, path)
                for _ in range(100):
                    if redis.cli("EXISTS", key).strip() == "1":
                        break
                    time.sleep(0.05)
                reply = _range_get(b, path, value)
                assert origin.hits[path] == 1, f"{path} was not filled from L2"
                _assert_parts(reply, _page(size), spans, f"L2 {size} {value}")


def test_range_sie_bytes(ng: Nginx) -> None:
    """A stale-if-error answer slices the stored page, not the error body: one
    range gets its own bytes, several get the whole page."""
    with _page_node(ng, "cache_turbo_cache_control honor;\n"
                        "cache_turbo_stale_mult 1;\n"
                        "cache_turbo_breaker off;") as node:
        origin, port, _, _ = node
        origin.headers = {"Cache-Control": "max-age=1, stale-if-error=60"}
        size = 70000
        page = _page(size)
        assert _range_get(port, f"/p{size}")[1] == page
        time.sleep(2.3)
        for mode in ("503", "drop"):
            origin.mode = mode
            for value, want in (
                    ("bytes=100-199", page[100:200]),
                    ("bytes=40000-40009", page[40000:40010]),
                    ("bytes=-50", page[-50:]),
                    ("bytes=0-3,5-", page)):
                status, body, headers = _range_get(port, f"/p{size}", value)
                what = f"SIE {mode} {value}: {status} {headers}"
                assert headers.get("x-cache") == "STALE-IF-ERROR", what
                assert status == (200 if "," in value else 206), what
                assert body == want, f"{what}: wrong bytes ({len(body)})"
            assert _range_get(port, f"/p{size}")[:2] == (200, page)
            _assert_refused_keepalive(port, f"/p{size}", page, f"SIE {mode}")


_VF_DATE = "Wed, 21 Oct 2015 07:28:00 GMT"
_VF_EARLIER = "Tue, 20 Oct 2015 07:28:00 GMT"
_VF_LATER = "Thu, 22 Oct 2015 07:28:00 GMT"
_VF_BOTH = [("ETag", '"t"'), ("Last-Modified", _VF_DATE)]
_VF_PART = {"Range": "bytes=2-5"}

# (request headers, status) for a stored page with ETag "t" and _VF_DATE.
_VF_MATCH: list[tuple[dict[str, str], int]] = [
    (_VF_PART, 206),
    ({"Range": "bytes=900-"}, 416),
    ({"If-Range": '"t"'} | _VF_PART, 206),
    ({"If-Range": '"x"'} | _VF_PART, 200),
    ({"If-Range": _VF_DATE} | _VF_PART, 206),
    ({"If-Range": _VF_EARLIER} | _VF_PART, 200),
]
# The same page while it is fresh: the cache may answer 304.
_VF_FRESH: list[tuple[dict[str, str], int]] = [
    ({"If-None-Match": '"t"'}, 304),
    ({"If-None-Match": 'W/"t"'}, 304),
    ({"If-None-Match": '"x"'}, 200),
    ({"If-Modified-Since": _VF_DATE}, 304),
    ({"If-Modified-Since": _VF_EARLIER}, 200),
    ({"If-None-Match": '"t"', "If-Modified-Since": _VF_EARLIER}, 304),
    ({"If-None-Match": '"x"', "If-Modified-Since": _VF_DATE}, 200),
    ({"If-None-Match": '"t"'} | _VF_PART, 304),
]
# While it is stale the cache cannot say "not modified": the whole page.
_VF_STALE = [(headers, 200 if status == 304 else status)
             for headers, status in _VF_FRESH[:-1]]


def _vf_get(port: int, path: str, method: str = "GET",
            headers: dict[str, str] | None = None):
    """(status, body, {name: [values]})"""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        fields: dict[str, list[str]] = {}
        for name, value in resp.getheaders():
            fields.setdefault(name.lower(), []).append(value)
        return resp.status, body, fields
    finally:
        conn.close()


def _vf_check(port: int, path: str, cases, state: str) -> list[str]:
    """Every case as GET and HEAD against a stored 200 byte page. Returns what
    is wrong, so that one run shows every wrong answer."""
    page, wrong = _page(200), []
    for headers, want in cases:
        for method in ("GET", "HEAD"):
            status, body, got = _vf_get(port, path, method, headers)
            seen = f"{state} {path} {method} {headers}: {status}, want {want}"
            if status != want:
                wrong.append(seen)
                continue
            if status in (200, 206, 304):
                full = page if status == 200 else page[2:6]
                if body != (b"" if method == "HEAD" or status == 304
                            else full):
                    wrong.append(f"{seen}: body {body!r}")
                if got.get("x-cache") != [state]:
                    wrong.append(f"{seen}: x-cache {got.get('x-cache')}")
            # A test build stamps its counters again on a 416 or 412.
            twice = [name for name, values in got.items() if len(values) > 1
                     and not name.startswith("x-cache-turbo-test-")]
            if twice:
                wrong.append(f"{seen}: sent twice: {twice}")
    return wrong


_VF_ORIGIN = [
    ({"If-Match": '"t"'}, 200),
    ({"If-Match": ""}, 412),
    ({"If-Match": "*"}, 200),
    ({"If-Match": '"x"'}, 412),
    ({"If-Match": '"x", "t"'}, 200),
    ({"If-Match": '"x","t"'}, 200),
    ({"If-Match": 'W/"t"'}, 412),
    ({"If-Unmodified-Since": _VF_DATE}, 200),
    ({"If-Unmodified-Since": _VF_LATER}, 200),
    ({"If-Unmodified-Since": _VF_EARLIER}, 412),
    ({"If-Unmodified-Since": "Tue Oct 20 07:28:00 2015"}, 412),
    ({"If-Unmodified-Since": "yesterday"}, 200),
    ({"If-Match": '"t"', "If-Unmodified-Since": _VF_EARLIER}, 200),
    ({"If-Match": '"x"', "If-Unmodified-Since": _VF_LATER}, 412),
]


def _vf_assert_forward(before, after, seen, method, fields):
    assert after == before + 1, "origin-only precondition was not forwarded once"
    expected = {name: fields.get(name)
                for name in ("If-Match", "If-Unmodified-Since")}
    assert seen == (method, expected), "origin precondition values were changed"


def _vf_forward_check(origin, port, path, method, fields, want):
    before = origin.hits[path]
    status, body, got = _vf_get(port, path, method, fields)
    _vf_assert_forward(before, origin.hits[path], origin.requests[path][-1],
                       method, fields)
    assert status == want, (path, method, fields, status, want)
    assert body == (b"" if method == "HEAD" else _page(200)), (path, body)
    assert got.get("x-cache") not in (["HIT"], ["STALE"]), got


def _vf_origin_asctime_control():
    """The origin must treat an older asctime HTTP-date as UTC."""
    origin = _PageOrigin(0)
    try:
        origin.headers, origin.preconditions = _VF_BOTH, True
        for method in ("GET", "HEAD"):
            _vf_forward_check(origin, origin.server.server_address[1],
                              "/p200-asctime-utc", method,
                              {"If-Unmodified-Since": "Tue Oct 20 07:28:00 2015"},
                              412)
    finally:
        origin.close()


def _vf_forward_early_exclusions(ng):
    """Early request exclusions precede the origin-only only-if-cached guard."""
    with _page_node(ng, "cache_turbo_valid 60s;") as node:
        origin, port, _, _ = node
        origin.headers, origin.preconditions = _VF_BOTH, True
        for name, extra, want, contacts in (
            ("eligible", {}, 504, 0),
            ("authorization", {"Authorization": "Bearer fixture-only"}, 200, 1),
            ("method-override", {"X-HTTP-Method-Override": "GET"}, 200, 1),
        ):
            path = f"/p200-early-{name}"
            assert _vf_get(port, path)[0] == 200
            assert _vf_get(port, path, headers={
                "Cache-Control": "only-if-cached"})[2].get("x-cache") == ["HIT"]
            assert origin.hits[path] == 1, (name, "warm qualification reached origin")
            fields = {"If-Match": '"t"', "Cache-Control": "only-if-cached"} | extra
            before = origin.hits[path]
            status, body, got = _vf_get(port, path, headers=fields)
            assert status == want, (name, status, want)
            assert origin.hits[path] == before + contacts, (name, "origin contacts")
            if contacts:
                _vf_assert_forward(before, origin.hits[path], origin.requests[path][-1],
                                   "GET", fields)
                assert body == _page(200), (name, body)
                assert got.get("x-cache") not in (["HIT"], ["STALE"]), (name, got)


def _vf_forward_local_states(ng):
    import threading

    # Separate paths for each request: a successful forwarded GET can refresh
    # the entry. Qualify every warmed/stale copy before the conditional request.
    for state in ("MISS", "HIT", "STALE"):
        valid = "1s" if state == "STALE" else "60s"
        with _page_node(ng, f"cache_turbo_valid {valid}; "
                           "cache_turbo_stale_mult 8; "
                           "cache_turbo_breaker off; cache_turbo_background_update_max 1;",
                        more={"/": "cache_turbo_beta 10;",
                              "/hold/": "cache_turbo_beta 1000000;"}) as node:
            origin, port, _, _ = node
            origin.headers, origin.preconditions = _VF_BOTH, True
            paths = [(f"/p200-forward-{i}-{method}", method, fields, want)
                     for i, (fields, want) in enumerate(_VF_ORIGIN)
                     for method in ("GET", "HEAD")]
            for path, method, fields, want in paths:
                if state != "MISS":
                    assert _vf_get(port, path)[0] == 200
                    assert _vf_get(port, path, headers={
                        "Cache-Control": "only-if-cached"})[2].get("x-cache") == ["HIT"]
                release = None
                try:
                    if state == "STALE":
                        # Age each path immediately before its check so earlier
                        # cases cannot consume this copy's supported stale window.
                        hold = "/hold" + path
                        assert _vf_get(port, hold)[0] == 200
                        release = origin.hold[hold] = threading.Event()
                        time.sleep(2.3)
                        assert _vf_get(port, hold)[2].get("x-cache") == ["STALE"]
                        for _ in range(100):
                            if origin.hits[hold] == 2:
                                break
                            time.sleep(0.02)
                        assert origin.hits[hold] == 2 and origin.not_modified[hold] == 0
                        assert _vf_get(port, path, headers={
                            "Cache-Control": "only-if-cached"})[2].get("x-cache") == ["STALE"]
                        assert origin.hits[path] == 1, "stale qualification refreshed"
                    _vf_forward_check(origin, port, path, method, fields, want)
                    count = origin.hits[path]
                    status, _, _ = _vf_get(port, path, method,
                                           fields | {"Cache-Control": "only-if-cached"})
                    assert status == 504 and origin.hits[path] == count

                finally:
                    if release is not None:
                        release.set()


def _vf_forward_l2(ng, redis):
    with _page_node(ng, "cache_turbo_valid 60s;", redis.port) as node:
        origin, a, b, _ = node
        origin.headers, origin.preconditions = _VF_BOTH, True
        for i, (fields, want) in enumerate(_VF_ORIGIN):
            for method in ("GET", "HEAD"):
                path = f"/p200-origin-l2-{i}-{method}"
                assert _vf_get(a, path)[0] == 200
                for _ in range(100):
                    if redis.cli("EXISTS", l2_key(path, prefix="rng:")).strip() == "1":
                        break
                    time.sleep(0.05)
                assert redis.cli("EXISTS", l2_key(path, prefix="rng:")).strip() == "1"
                # b has no L1 copy; the shared entry exists but must not answer
                # the origin-only conditional request. Local L2 fills are
                # independently qualified by the caller's existing cases.
                _vf_forward_check(origin, b, path, method, fields, want)



def _vf_stacked_http(root, cache):
    return f"""{cache}_cache_path {root}/disk keys_zone=native:1m;
    map $cache_turbo_origin_preconditions $ct_native_zone {{
        1 off;
        default native;
    }}"""


def _vf_stacked_origin_preconditions(ng, *, fastcgi=False):
    # The wordpress cookie makes CT defer while native disk still caches.
    # Static zone + bypass/no-cache is an independently observed red control:
    # it strips the origin fields and sends 412 for the origin's combined 200.
    cache = "fastcgi" if fastcgi else "proxy"
    native = ("cache_turbo_backend wordpress; cache_turbo_suppress_native on; "
              f"{cache}_cache $ct_native_zone; {cache}_cache_valid 200 60s; "
              f"{cache}_no_cache $cache_turbo_active; "
              f"{cache}_cache_bypass $cache_turbo_active; "
              "set $pre_access_presence $cache_turbo_origin_preconditions; "
              "add_header X-Origin-Preconditions $pre_access_presence always; "
              "add_header X-CT-Probe $cache_turbo_status always; "
              "add_header X-Native-Probe $upstream_cache_status always;")
    if fastcgi:
        native += "fastcgi_cache_key $request_uri;"
    cases = [
        ({"If-Match": '"t"', "If-Unmodified-Since": _VF_EARLIER}, 200),
        ({"If-Match": '"x"', "If-Unmodified-Since": _VF_LATER}, 412),
        ({"If-Match": '"t"'}, 200),
        ({"If-Match": ""}, 412),
        ({"If-Match": '"x"'}, 412),
        ({"If-Unmodified-Since": _VF_DATE}, 200),
        ({"If-Unmodified-Since": _VF_EARLIER}, 412),
    ]
    cookie = {"Cookie": "wordpress_logged_in_fixture=active"}
    modes = (True,) if fastcgi else (True, False)
    for enabled in modes:
        with _page_node(ng, "cache_turbo_valid 60s;",
                        more={"/stack/": native},
                        http_extra=lambda root: _vf_stacked_http(root, cache),
                        enabled=enabled, fastcgi=fastcgi) as node:
            origin, port, _, _ = node
            origin.headers, origin.preconditions = _VF_BOTH, True
            for i, (fields, want) in enumerate(cases):
                for method in ("GET", "HEAD"):
                    path = f"/stack/p200-{i}-{method}"
                    hit_method = method if fastcgi else "GET"
                    for state, ordinary in (("MISS", "GET"), ("HIT", hit_method)):
                        status, body, got = _vf_get(port, path, ordinary, cookie)
                        assert status == 200 and body == (b"" if ordinary == "HEAD" else _page(200))
                        assert got.get("x-origin-preconditions") == ["0"], got
                        if enabled:
                            assert got.get("x-ct-probe") == ["BYPASS"], got
                        assert got.get("x-native-probe") == [state], got
                        assert origin.hits[path] == 1
                    status, body, got = _vf_get(port, path, method, cookie | fields)
                    _vf_assert_forward(1, origin.hits[path], origin.requests[path][-1],
                                       method, fields)
                    assert origin.statuses[path][-1] == want, origin.statuses[path]
                    assert status == origin.statuses[path][-1], (status, got)
                    assert body == (b"" if method == "HEAD" else _page(200))
                    assert got.get("x-native-probe") is None, got
                    assert got.get("x-origin-preconditions") == ["1"], got
                    if enabled and not fastcgi:
                        status, _, got = _vf_get(
                            port, path, method,
                            cookie | fields | {"Cache-Control": "only-if-cached"})
                        assert status == 504 and origin.hits[path] == 2
                        assert got.get("x-native-probe") is None, got
                    status, body, got = _vf_get(port, path, headers=cookie)
                    assert (status, body) == (200, _page(200))
                    assert got.get("x-native-probe") == ["HIT"], got
                    assert origin.hits[path] == 2


def test_conditional_fields_hit(ng: Nginx) -> None:
    """Local validators use stored metadata while origin preconditions pass through."""
    no_page = [
        ({"If-Modified-Since": _VF_LATER}, 200),
        ({"If-None-Match": '"t"'}, 200),
        ({"If-None-Match": "*"}, 304),
        ({"If-Range": '"t"'} | _VF_PART, 200),
        ({"If-Range": _VF_DATE} | _VF_PART, 200),
    ]
    weak = [
        ({"If-None-Match": '"t"'}, 304),
        ({"If-None-Match": 'W/"t"'}, 304),
        ({"If-Range": '"t"'} | _VF_PART, 200),
    ]
    pages = (
        ("/p200-both", _VF_BOTH, _VF_MATCH + _VF_FRESH),
        ("/p200-none", [], no_page),
        ("/p200-weak", [("ETag", 'W/"t"')], weak),
        ("/p200-broken", [("Last-Modified", "yesterday")], no_page),
    )
    wrong = []
    with _page_node(ng, "cache_turbo_valid 60s;") as node:
        origin, port, _, _ = node
        for path, headers, cases in pages:
            origin.headers = headers
            assert _vf_get(port, path)[:2] == (200, _page(200)), path
            wrong += _vf_check(port, path, cases, "HIT")
            _, _, got = _vf_get(port, path)
            for name, value in headers:
                if got.get(name.lower()) != [value]:
                    wrong.append(f"{path}: {name} is {got.get(name.lower())}")
            assert origin.hits[path] == 1, f"{path}: {origin.hits[path]}"
    assert not wrong, "\n".join(wrong)
    _vf_origin_asctime_control()
    _vf_forward_early_exclusions(ng)
    _vf_forward_local_states(ng)
    _vf_stacked_origin_preconditions(ng)
    _vf_stacked_origin_preconditions(ng, fastcgi=True)


def test_conditional_fields_other_status(ng: Nginx) -> None:
    """Conditions are for a 200: a stored 404 stays a 404."""
    with _page_node(ng, "cache_turbo_valid 60s;\n"
                        "cache_turbo_valid 404 60s;") as node:
        origin, port, _, _ = node
        origin.headers, origin.mode = _VF_BOTH, "404"
        assert _vf_get(port, "/p200")[0] == 404
        for headers in ({}, {"If-None-Match": '"t"'},
                        {"If-Modified-Since": _VF_DATE}, _VF_PART):
            status, body, got = _vf_get(port, "/p200", headers=headers)
            assert (status, body) == (404, _page(200)), (headers, status)
            assert got.get("x-cache") == ["HIT"], (headers, got)
        assert origin.hits["/p200"] == 1


def test_conditional_if_modified_since_modes(ng: Nginx) -> None:
    """A HIT follows if_modified_since. If-None-Match decides alone when it is
    there, whatever the mode."""
    modes = {"/none/": "", "/off/": "if_modified_since off;",
             "/exact/": "if_modified_since exact;",
             "/before/": "if_modified_since before;"}
    want = {"/none/": (200, 304, 200), "/off/": (200, 200, 200),
            "/exact/": (200, 304, 200), "/before/": (200, 304, 304)}
    wrong = []
    with _page_node(ng, "cache_turbo_valid 60s;", more=modes) as node:
        origin, port, _, _ = node
        origin.headers = _VF_BOTH
        for place, dates in want.items():
            path = f"{place}p200"
            assert _vf_get(port, path)[0] == 200
            cases = [({"If-Modified-Since": date}, status)
                     for date, status in zip(
                         (_VF_EARLIER, _VF_DATE, _VF_LATER), dates,
                         strict=True)]
            cases += [
                ({"If-Modified-Since": "yesterday"}, 200),
                ({"If-None-Match": '"t"', "If-Modified-Since": _VF_EARLIER},
                 304),
                ({"If-None-Match": '"x"', "If-Modified-Since": _VF_DATE}, 200),
            ]
            wrong += _vf_check(port, path, cases, "HIT")
            assert origin.hits[path] == 1, f"{path}: {origin.hits[path]}"
    assert not wrong, "\n".join(wrong)


def _vf_expiry(fields: dict[str, list[str]], now: float):
    """Expires as [seconds from now] when it is a date near now."""
    import email.utils
    values = []
    for value in fields.get("expires", []):
        left = email.utils.parsedate_to_datetime(value).timestamp() - now
        values.append(round(left / 20) if abs(left) < 86400 else value)
    return values


def test_conditional_fields_filters_hit_matches_miss(ng: Nginx) -> None:
    """The filters behind the cache (expires, ssi, gzip and, when built in,
    sub_filter) send the same header fields on a HIT as on the MISS."""
    import subprocess

    places = {
        "/bare/": "",
        "/hour/": "expires 1h;",
        "/modified/": "expires modified 1h;",
        "/epoch/": "expires epoch;",
        "/add/": 'add_header Cache-Control "no-transform";',
        "/ssi/": "ssi on; ssi_types text/plain;",
        "/gzip/": "gzip on; gzip_types text/plain; gzip_min_length 1;",
    }
    built = subprocess.run([str(ng.binary), "-V"], capture_output=True,
                           text=True).stderr
    if "http_sub_module" in built:
        places["/sub/"] = "sub_filter_types text/plain; sub_filter 0000 zzzz;"
    base = _VF_BOTH + [("Cache-Control", "public, s-maxage=60"),
                       ("Cache-Control", "max-age=60")]
    old = [("Expires", _VF_LATER)]
    ask = {"Accept-Encoding": "gzip"}
    wrong = []
    with _page_node(ng, "cache_turbo_valid 60s;", more=places) as node:
        origin, port, _, _ = node
        for place in places:
            for kind, headers in (("new", base), ("old", base + old)):
                path = f"{place}p2000-{kind}"
                origin.headers = headers
                now = time.time()
                _, body, miss = _vf_get(port, path, headers=ask)
                assert "x-cache" not in miss, (path, miss)
                for method in ("GET", "HEAD"):
                    _, again, hit = _vf_get(port, path, method, ask)
                    assert hit.get("x-cache") == ["HIT"], (path, hit)
                    if method == "GET" and again != body:
                        wrong.append(f"{path}: body differs")
                    for name in ("etag", "last-modified", "cache-control"):
                        if hit.get(name) != miss.get(name):
                            wrong.append(f"{path} {method} {name}: MISS "
                                         f"{miss.get(name)} HIT "
                                         f"{hit.get(name)}")
                    if _vf_expiry(hit, now) != _vf_expiry(miss, now):
                        wrong.append(f"{path} {method} expires: MISS "
                                     f"{miss.get('expires')} HIT "
                                     f"{hit.get('expires')}")
                assert origin.hits[path] == 1, f"{path}: {origin.hits[path]}"
        # The filters really did their work.
        def sent(where: str, name: str):
            return _vf_get(port, where, headers=ask)[2].get(name)
        assert len(sent("/bare/p2000-old", "cache-control")) == 2
        assert sent("/epoch/p2000-old", "cache-control") == ["no-cache"], wrong
        assert sent("/gzip/p2000-new", "etag") == ['W/"t"'], wrong
        assert sent("/ssi/p2000-new", "last-modified") is None, wrong
    assert not wrong, "\n".join(wrong)


def test_conditional_fields_stale_and_renewed(ng: Nginx) -> None:
    """A stale page judges local validators and If-Range by its
    own fields but never answers 304. After a background 304 the page is fresh
    again, with the same fields. A crowd on a stale page starts one refresh;
    the origin holds its answer so that the page stays stale for the checks."""
    import threading

    # A bare cache_turbo_valid in each location: a renewed /renew/ page has to
    # stay fresh for at least one whole second.
    with _page_node(ng, "cache_turbo_stale_mult 8;\ncache_turbo_breaker off;",
                    more={"/still/": "cache_turbo_valid 1s; "
                                     "cache_turbo_beta 1000000; "
                                     "cache_turbo_lock_ttl 60s; expires 1h;",
                          "/renew/": "cache_turbo_valid 2s; "
                                     "cache_turbo_beta 1000000;"}) as node:
        origin, port, _, _ = node
        origin.headers = _VF_BOTH + [("Expires", _VF_LATER)]
        still, renew = "/still/p200", "/renew/p200"
        for path in (still, renew):
            assert _vf_get(port, path)[0] == 200
        time.sleep(2.3)
        # The high beta makes the first stale request start the refresh.
        release = origin.hold[still] = threading.Event()
        try:
            wrong = _vf_check(port, still, _VF_MATCH + _VF_STALE, "STALE")
            got = _vf_get(port, still)[2]
            if got.get("cache-control") != ["max-age=3600"]:
                wrong.append(f"stale Cache-Control: {got.get('cache-control')}")
            for _ in range(100):
                if origin.hits[still] > 1:
                    break
                time.sleep(0.02)
            assert origin.hits[still] == 2, origin.hits[still]
            assert origin.not_modified[still] == 0, "the refresh was not held"
        finally:
            release.set()

        for _ in range(100):
            if _vf_get(port, renew)[2].get("x-cache") == ["HIT"] \
                    and origin.not_modified[renew] == 1:
                break
            time.sleep(0.02)
        assert origin.not_modified[renew] == 1, "the page was not renewed by a 304"
        wrong += _vf_check(port, renew, _VF_MATCH[:4] + _VF_FRESH[:1], "HIT")
        assert origin.hits[renew] == 2, origin.hits[renew]
    assert not wrong, "\n".join(wrong)


def test_conditional_fields_sie(ng: Nginx) -> None:
    """A stale-if-error answer has the fields of the stored page, not those of
    the error, for If-Range and for expires."""
    error = [("ETag", '"error"'), ("Last-Modified", _VF_LATER),
             ("Cache-Control", "no-store"), ("Cache-Control", "private"),
             ("Expires", _VF_EARLIER)]
    cases = [case for case in _VF_MATCH if "If-Range" in case[0]]
    cases.append(({"If-Range": '"error"'} | _VF_PART, 200))
    keep = [("Cache-Control", "max-age=1"),
            ("Cache-Control", "stale-if-error=60")]
    with _page_node(ng, "cache_turbo_cache_control honor;\n"
                        "cache_turbo_stale_mult 1;\n"
                        "cache_turbo_breaker off;",
                    more={"/hour/": "expires 1h;"}) as node:
        origin, port, _, _ = node
        origin.headers = _VF_BOTH + keep
        origin.error_headers = error
        for path in ("/p200", "/hour/p200"):
            assert _vf_get(port, path)[0] == 200
        time.sleep(2.3)
        origin.mode = "503"
        wrong = _vf_check(port, "/hour/p200", cases, "STALE-IF-ERROR")
        # No answer asked the origin more than once.
        asked = origin.hits["/hour/p200"]
        assert asked <= 1 + 2 * len(cases), asked
        for path, control in (("/p200", [value for _, value in keep]),
                              ("/hour/p200", ["max-age=3600"])):
            got = _vf_get(port, path)[2]
            seen = [got.get(name) for name in
                    ("x-cache", "etag", "last-modified", "cache-control")]
            if seen != [["STALE-IF-ERROR"], ['"t"'], [_VF_DATE], control]:
                wrong.append(f"{path}: {seen}")
    assert not wrong, "\n".join(wrong)


def test_conditional_fields_l2_fill(ng: Nginx, redis: RedisServer) -> None:
    """The same on a page another node stored: first the answer that fills
    from L2, then the HIT on the copy it kept."""
    wrong = []
    with _page_node(ng, "cache_turbo_valid 60s;", redis.port,
                    more={"/hour/": "expires 1h;"}) as node:
        origin, a, b, _ = node
        origin.headers = _VF_BOTH + [("Cache-Control", "public"),
                                     ("Cache-Control", "max-age=60")]
        for n, case in enumerate(_VF_MATCH + _VF_FRESH):
            path = f"/hour/p200-{n}"
            assert _vf_get(a, path)[0] == 200
            for _ in range(100):
                if redis.cli("EXISTS", l2_key(path, prefix="rng:")
                             ).strip() == "1":
                    break
                time.sleep(0.05)
            wrong += _vf_check(b, path, [case], "HIT")
            got = _vf_get(b, path)[2].get("cache-control")
            if got != ["max-age=3600"]:
                wrong.append(f"{path}: Cache-Control {got}")
            assert origin.hits[path] == 1, f"{path} was not filled from L2"
    assert not wrong, "\n".join(wrong)
    _vf_forward_l2(ng, redis)


def test_cache_control_malformed_refused(ng: Nginx) -> None:
    """An open quote or a semicolon must not hide private or max-age=0; a
    quoted semicolon or comma is not a separator."""
    import urllib.parse

    cc, cdn = "Cache-Control", "CDN-Cache-Control"
    cases = (
        (cc, 'foo="x, private', 2),
        (cc, 'foo="x', 2),
        (cc, 'foo="x\\", private', 2),
        (cdn, 'foo="x, no-store', 2),
        (cc, "private; max-age=0", 2),
        (cc, "public; max-age=0", 2),
        (cc, "max-age=60;no-store", 2),
        (cc, 'ext="a;b", max-age=60', 1),
        (cc, 'ext="a\\"; private", max-age=60', 1),
        (cc, "max-age=60;", 1),
    )
    with _page_node(ng, "cache_turbo_valid 60s;") as node:
        origin, port, _, _ = node
        wrong = []
        for n, (name, value, fetches) in enumerate(cases):
            path = f"/cc{n}?{name}={urllib.parse.quote(value)}"
            for _ in range(2):
                assert _range_get(port, path)[:2] == (200, b"cc")
            if origin.hits[path] != fetches:
                wrong.append(f"{name}: {value} -> {origin.hits[path]} fetches,"
                             f" want {fetches}")
        assert not wrong, "; ".join(wrong)


PAST_EXPIRES = "Thu, 01 Jan 1970 00:00:10 GMT"


def _expires_in(seconds: int) -> str:
    return email.utils.formatdate(time.time() + seconds, usegmt=True)


def test_expires_decides_storage(ng: Nginx) -> None:
    """In honor mode a past Expires, or one that is no date, is max-age=0: the
    page is not stored. max-age and s-maxage make Expires irrelevant."""
    cc = "Cache-Control"
    honor = (
        ({"Expires": PAST_EXPIRES}, 2),
        ({"Expires": "0"}, 2),
        ({"Expires": "-1"}, 2),
        ({"Expires": PAST_EXPIRES, cc: "must-revalidate"}, 2),
        ({"Expires": PAST_EXPIRES, cc: "public"}, 2),
        ({cc: "max-age=0"}, 2),
        ({"Expires": _expires_in(3600)}, 1),
        ({"Expires": PAST_EXPIRES, cc: "max-age=60"}, 1),
        ({"Expires": "0", cc: "s-maxage=60"}, 1),
        ({"Expires": "0", "CDN-Cache-Control": "max-age=60"}, 1),
        ({}, 1),
    )
    # Outside honor mode Expires has no say.
    other = (({"Expires": PAST_EXPIRES}, 1), ({"Expires": "0"}, 1))
    wrong = []
    for mode, cases in (("honor", honor), ("respect", other),
                        ("ignore", other)):
        with _page_node(ng, "cache_turbo_valid 60s;\n"
                            f"cache_turbo_cache_control {mode};") as node:
            origin, port, _, _ = node
            for n, (headers, fetches) in enumerate(cases):
                path = f"/p100-{n}"
                origin.by_path[path] = headers
                served = []
                for _ in range(2):
                    status, body, got = _range_get(port, path)
                    assert (status, body) == (200, _page(100))
                    served.append(got.get("x-cache"))
                want = [None, "HIT" if fetches == 1 else None]
                if served != want or origin.hits[path] != fetches:
                    wrong.append(f"{mode} {headers}: {served}, "
                                 f"{origin.hits[path]} fetches")
    assert not wrong, "; ".join(wrong)


def test_expires_past_counts_as_cache_control_refusal(ng: Nginx) -> None:
    """The refusal is counted where max-age=0 is counted."""
    for n, value in enumerate((PAST_EXPIRES, "0")):
        before = _admin_stat(ng, "refuse_cache_control")
        _, _, headers = fetch(ng.port, f"/cc7/exprefuse{n}",
                              headers={"X-Want-Expires": value})
        assert headers.get("expires") == value, headers
        after = _admin_stat(ng, "refuse_cache_control")
        assert after == before + 1, f"Expires: {value}: {before} -> {after}"


def test_expires_past_crowd_costs_no_more_than_max_age_0(ng: Nginx) -> None:
    """20 clients at once on a page with a past Expires cost the origin no more
    fetches than on the same page with max-age=0."""
    import concurrent.futures

    crowd = 20
    pages = {"/p100-maxage": {"Cache-Control": "max-age=0"},
             "/p100-past": {"Expires": PAST_EXPIRES},
             "/p100-zero": {"Expires": "0"}}
    with _page_node(ng, "cache_turbo_valid 60s;\n"
                        "cache_turbo_cache_control honor;") as node:
        origin, port, _, _ = node
        origin.by_path = pages
        origin.body_delay = 0.3
        for path in pages:
            with concurrent.futures.ThreadPoolExecutor(crowd) as pool:
                got = list(pool.map(lambda _, p=path: _range_get(port, p),
                                    range(crowd)))
            assert all(g[:2] == (200, _page(100)) for g in got), path
            assert all("x-cache" not in g[2] for g in got), \
                f"{path} was served from the cache"
        limit = origin.hits["/p100-maxage"]
        assert 0 < limit <= crowd, origin.hits
        for path in ("/p100-past", "/p100-zero"):
            assert origin.hits[path] <= limit, origin.hits


def test_expires_past_refresh_keeps_a_deadline(ng: Nginx) -> None:
    """A stored page whose refresh brings a past or invalid Expires, as a full
    answer or as a 304, is not served past its own stale window (6s here) while
    the backend is down."""
    etag = {"ETag": '"e"'}
    pages = {}
    for n, value in enumerate((PAST_EXPIRES, "0")):
        pages[f"/p100-full{n}"] = ({}, {"Expires": value})
        pages[f"/p100-cond{n}"] = (etag, etag | {"Expires": value})
    with _page_node(ng, "cache_turbo_valid 60s;\n"
                        "cache_turbo_cache_control honor;\n"
                        "cache_turbo_stale_mult 2;\n"
                        "cache_turbo_keep_stale off;\n"
                        "cache_turbo_breaker off;") as node:
        origin, port, _, _ = node
        begin = time.monotonic()
        start = _expires_in(3)
        for path, (first, _) in pages.items():
            origin.by_path[path] = first | {"Expires": start}
            assert _range_get(port, path)[0] == 200
        for path, (_, later) in pages.items():
            origin.by_path[path] = later
        assert all(_range_get(port, path)[2].get("x-cache") for path in pages), \
            "fixture: the pages were not stored"

        def refreshed(path: str) -> bool:
            _range_get(port, path)
            seen = origin.not_modified if "cond" in path else origin.hits
            return seen[path] >= (1 if "cond" in path else 2)

        for path in pages:
            assert wait_for(lambda p=path: refreshed(p), timeout=5.0), \
                f"{path} was not refreshed: {origin.hits}"
        origin.mode = "503"
        time.sleep(max(0.0, begin + 7.5 - time.monotonic()))
        got = {path: _range_get(port, path) for path in pages}
        wrong = {path: (g[0], g[2].get("x-cache")) for path, g in got.items()
                 if g[0] != 503 or "x-cache" in g[2]}
        assert not wrong, f"served without a deadline: {wrong}"


def test_expires_passes_while_body_arrives(ng: Nginx) -> None:
    """An Expires that is over before the body is complete leaves no copy."""
    import json

    with _page_node(ng, "cache_turbo_valid 60s;\n"
                        "cache_turbo_cache_control honor;") as node:
        origin, port, _, _ = node
        origin.by_path["/p100"] = {"Expires": _expires_in(2)}
        origin.body_delay = 3.0

        def refusals() -> int:
            return json.loads(fetch(port, "/_cache")[1])["refuse_cache_control"]

        before = refusals()
        assert _range_get(port, "/p100")[:2] == (200, _page(100))
        after = refusals()
        assert after == before + 1, f"refusals: {before} -> {after}"
        origin.body_delay = 0.0
        status, body, headers = _range_get(port, "/p100")
        assert (status, body) == (200, _page(100))
        assert "x-cache" not in headers, f"an expired copy was kept: {headers}"
        assert origin.hits["/p100"] == 2, origin.hits


def test_explicit_raw_key_distinct_sessionids(
        ng: Nginx, origin: Origin) -> None:
    """Explicit raw-key compatibility: an operator-supplied
    cache_turbo_key $scheme$host$request_uri keeps the full raw query, so two
    distinct sessionid values get DISTINCT cache entries instead of aliasing onto
    one normalized key (which could serve user A's page to user B). The same
    sessionid still HITs its own entry."""
    base = origin.hits
    _, ba, ha = fetch(ng.port, "/safekey/p?sessionid=AAA")
    assert "x-cache" not in ha, "first (sessionid=AAA) should miss"
    _, bb, hb = fetch(ng.port, "/safekey/p?sessionid=BBB")
    assert "x-cache" not in hb, \
        f"a different sessionid must NOT alias, got X-Cache={hb.get('x-cache')}"
    assert bb != ba, "two sessionids shared one cache entry (cross-user leak)"
    assert origin.hits == base + 2, "the two sessionids should each reach origin"
    _, ba2, ha2 = fetch(ng.port, "/safekey/p?sessionid=AAA")
    assert ha2.get("x-cache") == "HIT" and ba2 == ba, \
        "the same sessionid must HIT its own entry"



def test_conditional_inm_304(ng: Nginx, origin: Origin) -> None:
    """v11: a HIT whose stored ETag matches If-None-Match is answered 304 with no
    body, served from cache (the origin is not hit again)."""
    s0, _, h0 = fetch_raw(ng.port, "/cond/cond-inm")
    assert s0 == 200 and "x-cache" not in h0, f"prime should miss: {s0} {h0}"
    assert h0.get("etag") == '"v11etag"', f"etag not surfaced: {h0.get('etag')}"
    before = origin.hits_for("cond-inm")
    s1, b1, h1 = fetch_raw(ng.port, "/cond/cond-inm",
                           headers={"If-None-Match": '"v11etag"'})
    assert s1 == 304, f"matching If-None-Match should be 304, got {s1}"
    assert b1 == "", f"304 must have no body, got {b1!r}"
    assert h1.get("x-cache") == "HIT", f"304 should be a cache HIT: {h1}"
    assert origin.hits_for("cond-inm") == before, "304 must be served from cache, not origin"


def test_conditional_inm_list_short_first(ng: Nginx, origin: Origin) -> None:
    """COR-11: an If-None-Match LIST whose FIRST tag is shorter than the cached
    ETag must still match a later equal tag — the parser skips to the next comma
    instead of bailing on the whole header."""
    s0, _, h0 = fetch_raw(ng.port, "/cond/cond-list")
    assert s0 == 200 and h0.get("etag") == '"v11etag"', f"prime: {s0} {h0}"
    before = origin.hits_for("cond-list")
    s1, b1, h1 = fetch_raw(ng.port, "/cond/cond-list",
                           headers={"If-None-Match": '"x", "v11etag"'})
    assert s1 == 304, f"a later matching tag must 304, got {s1}"
    assert b1 == "", f"304 must have no body, got {b1!r}"
    assert h1.get("x-cache") == "HIT" and origin.hits_for("cond-list") == before, \
        "304 from the list must be served from cache"


def test_conditional_inm_star(ng: Nginx) -> None:
    """v11: If-None-Match: * matches any cached representation -> 304."""
    fetch_raw(ng.port, "/cond/cond-star")                          # prime
    s, b, h = fetch_raw(ng.port, "/cond/cond-star",
                        headers={"If-None-Match": "*"})
    assert s == 304 and b == "", f"INM '*' should be 304/no-body: {s} {b!r}"
    assert h.get("x-cache") == "HIT"


def test_conditional_inm_mismatch_full(ng: Nginx) -> None:
    """v11: a non-matching If-None-Match serves the full cached body (200 HIT)."""
    _, b0, _ = fetch_raw(ng.port, "/cond/cond-miss")               # prime
    s, b, h = fetch_raw(ng.port, "/cond/cond-miss",
                        headers={"If-None-Match": '"other"'})
    assert s == 200, f"non-matching INM should be 200, got {s}"
    assert b == b0 and b, f"full body expected on mismatch: {b!r} vs {b0!r}"
    assert h.get("x-cache") == "HIT"


def test_conditional_ims_304(ng: Nginx) -> None:
    """If-Modified-Since equal to the stored Last-Modified -> 304. A later date
    needs `if_modified_since before`; see
    test_conditional_if_modified_since_modes."""
    fetch_raw(ng.port, "/cond/cond-ims")                           # prime (LM=2015-10-21)
    s, b, h = fetch_raw(ng.port, "/cond/cond-ims",
                        headers={"If-Modified-Since":
                                 "Wed, 21 Oct 2015 07:28:00 GMT"})
    assert s == 304 and b == "", f"IMS equal to LM should be 304: {s} {b!r}"
    assert h.get("x-cache") == "HIT"


def test_conditional_ims_old_full(ng: Nginx) -> None:
    """v11: If-Modified-Since earlier than Last-Modified means the client's copy
    is stale -> serve the full body (200 HIT), not 304."""
    _, b0, _ = fetch_raw(ng.port, "/cond/cond-imsold")             # prime
    s, b, h = fetch_raw(ng.port, "/cond/cond-imsold",
                        headers={"If-Modified-Since":
                                 "Tue, 20 Oct 2015 07:28:00 GMT"})
    assert s == 200, f"IMS-before-LM should be 200, got {s}"
    assert b == b0 and b, "full body expected when client copy is older"
    assert h.get("x-cache") == "HIT"


def test_conditional_inm_beats_ims(ng: Nginx) -> None:
    """v11 / RFC 7232 precedence: when both are present, If-None-Match decides.
    A matching INM yields 304 even though the IMS is older than Last-Modified."""
    fetch_raw(ng.port, "/cond/cond-prec")                          # prime
    s, b, _ = fetch_raw(ng.port, "/cond/cond-prec",
                        headers={"If-None-Match": '"v11etag"',
                                 "If-Modified-Since":
                                 "Tue, 20 Oct 2015 07:28:00 GMT"})
    assert s == 304 and b == "", \
        f"INM match must win over older IMS (304 expected): {s} {b!r}"



def test_conditional_inm_mismatch_beats_ims(ng: Nginx, origin: Origin) -> None:
    """A present nonmatching tag suppresses the date validator on cache hits."""
    path = "/cond/cond-prec-mismatch"
    status, original, _ = fetch_raw(ng.port, path)
    assert status == 200 and original
    before = origin.hits_for("cond-prec-mismatch")
    headers = {"If-None-Match": '"other"',
               "If-Modified-Since": "Thu, 22 Oct 2015 07:28:00 GMT"}
    for method in ("GET", "HEAD"):
        status, body, response = fetch_raw(ng.port, path, method=method,
                                           headers=headers)
        assert status == 200, f"{method} mismatching tag must win: {status}"
        assert body == (original if method == "GET" else ""), (method, body)
        assert response.get("x-cache") == "HIT", response
    assert origin.hits_for("cond-prec-mismatch") == before


def test_rfc6_stale_conditional_full(ng: Nginx, origin: Origin) -> None:
    """RFC-6: a 304 may only be answered from a FRESH entry. Once the entry is
    stale (served while a refresh is pending) a conditional request gets the
    full 200 body, never a 304 from an unvalidated stale copy.

    /condst/ has a 1s TTL (shared with test_p4_multi_directive_single_resolve,
    which sleeps past it to exercise the STALE path deliberately - do not
    widen it here; test_rfc1_request_max_stale moved to its own /maxstale/
    location with a wider stale window, see STALE-WINDOW-OVERSHOOT there).
    The fresh-conditional leg
    below must be primed and read back before that 1s elapses; on a loaded CI
    runner the two requests can straddle the boundary and the entry goes stale
    before the "fresh" leg is evaluated. That is an expired test precondition,
    not a product defect - retry with a fresh cache key (so a stale prior
    attempt's entry is never misread as this attempt's result), bounded.

    KNOWN SENSITIVITY COST: a real "entries go stale too early" regression (a
    TTL-computation bug shortening the effective window) produces the SAME
    200 + x-cache: STALE signature as a lost race, so it now has to reproduce on
    all 3 attempts to fail the build instead of failing on the first. Each
    swallowed attempt therefore prints a note rather than retrying silently -
    a run that logs these repeatedly across an UNLOADED runner is a product
    signal, not flake, and must be investigated rather than shrugged off.
    """
    last_fresh_state = None
    for attempt in range(3):
        key = f"/condst/cond-x-{attempt}"
        s0, _, h0 = fetch_raw(ng.port, key)                         # prime, fresh 1s
        assert s0 == 200 and h0.get("etag") == '"v11etag"', f"prime: {s0} {h0}"
        # while still fresh, a matching INM is a 304 (the existing fresh behaviour)
        sf, bf, hf = fetch_raw(ng.port, key,
                               headers={"If-None-Match": '"v11etag"'})
        if sf == 200 and hf.get("x-cache") == "STALE":
            # setup raced its own 1s TTL before the fresh leg could be read;
            # not a product failure - re-prime under a new key and retry.
            # Printed, never silent: see KNOWN SENSITIVITY COST above.
            print(f"    note: {key} went stale before the fresh conditional leg "
                  f"(attempt {attempt + 1}, age={hf.get('age')}); re-priming",
                  flush=True)
            last_fresh_state = (sf, bf, hf)
            continue
        assert sf == 304 and bf == "" and hf.get("x-cache") == "HIT", \
            f"fresh conditional should 304: {sf} {bf!r} {hf}"
        break
    else:
        raise AssertionError(
            "harness-timing precondition: /condst/ entry kept going stale "
            f"before the fresh conditional leg could run (last: {last_fresh_state})"
        )

    time.sleep(1.3)                                                # now stale
    s1, b1, h1 = fetch_raw(ng.port, key,
                           headers={"If-None-Match": '"v11etag"'})
    assert s1 == 200, f"stale conditional must serve full body, not 304: {s1}"
    assert b1, "stale conditional must carry the full body"
    assert h1.get("x-cache") == "STALE", \
        f"stale serve expected (beta 1, no refresh): {h1.get('x-cache')}"


def test_rfc3_date_stable_across_hits(ng: Nginx) -> None:
    """RFC-3: the Date emitted for a cached representation is stable across hits
    (it does not advance to "now" on every request) and Age tracks elapsed time
    consistently with it."""
    fetch_raw(ng.port, "/cond/date")                               # prime (miss)
    _, _, ha = fetch_raw(ng.port, "/cond/date")                    # HIT A
    assert ha.get("x-cache") == "HIT", f"second read should be a HIT: {ha}"
    assert ha.get("date"), "a cached HIT must carry a Date"
    age_a = int(ha.get("age", "0"))
    time.sleep(1.3)
    _, _, hb = fetch_raw(ng.port, "/cond/date")                    # HIT B (later)
    assert hb.get("x-cache") == "HIT", f"third read should be a HIT: {hb}"
    assert hb.get("date") == ha.get("date"), \
        f"Date must be stable across hits: {ha.get('date')} -> {hb.get('date')}"
    assert int(hb.get("age", "0")) > age_a, \
        f"Age must advance while Date holds: {age_a} -> {hb.get('age')}"


def test_rfc1_only_if_cached_miss_504(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.7): only-if-cached on a key in neither L1 nor L2 returns
    504 Gateway Timeout and never contacts the origin."""
    before = origin.hits
    s, _, _ = fetch_raw(ng.port, "/cond/oic-miss",
                        headers={"Cache-Control": "only-if-cached"})
    assert s == 504, f"only-if-cached miss must be 504, got {s}"
    assert origin.hits == before, "only-if-cached must not reach the origin"


def test_rfc1_only_if_cached_hit(ng: Nginx, origin: Origin) -> None:
    """RFC-1: only-if-cached is satisfied by a cache HIT (no origin contact)."""
    fetch_raw(ng.port, "/cond/oic-hit")                            # prime
    before = origin.hits
    s, b, h = fetch_raw(ng.port, "/cond/oic-hit",
                        headers={"Cache-Control": "only-if-cached"})
    assert s == 200 and b, f"only-if-cached HIT should serve the body: {s} {b!r}"
    assert h.get("x-cache") == "HIT" and origin.hits == before, \
        "only-if-cached HIT must be served from cache"


def test_rfc1_request_no_store(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.5): a request Cache-Control: no-store runs to the origin and
    its response is NOT stored — a following plain GET still misses."""
    before = origin.hits_for("/rns")
    s, _, h = fetch_raw(ng.port, "/cond/rns",
                        headers={"Cache-Control": "no-store"})
    assert s == 200, f"no-store request should still serve 200: {s}"
    assert "x-cache" not in h, "a no-store request is an origin miss, not a HIT"
    assert origin.hits_for("/rns") == before + 1, "no-store must reach the origin"
    # nothing was stored: the next plain GET is itself a miss (origin hit again)
    _s2, _, h2 = fetch_raw(ng.port, "/cond/rns")
    assert "x-cache" not in h2 and origin.hits_for("/rns") == before + 2, \
        f"no-store response must not have been cached: {h2}"


def test_request_cache_control_multifield_restrictive(
        ng: Nginx, origin: Origin) -> None:
    """REQUEST-CACHE-CONTROL-MULTIFIELD: every request Cache-Control
    field-line contributes to the combined value. Pin each restrictive boolean
    directive on the second line and then the first, so neither wire order can
    hide it behind an otherwise harmless field-line."""
    for order in ("restrictive-last", "restrictive-first"):
        def split(value: str, restrictive_last: bool =
                  order == "restrictive-last") -> list[tuple[str, str]]:
            lines = [("Cache-Control", "max-age=600"),
                     ("Cache-Control", value)]
            return lines if restrictive_last else list(reversed(lines))

        oic_key = f"/cond/oic-split-{order}"
        before = origin.hits
        status, _, _ = fetch_dup(ng.port, oic_key, split("only-if-cached"))
        assert status == 504 and origin.hits == before, (
            f"only-if-cached on either field-line must block origin contact "
            f"({order}): status={status}, hits={before}->{origin.hits}")

        nc_key = f"/cond/nocache-split-{order}"
        fetch_raw(ng.port, nc_key)                                 # prime
        before = origin.hits
        status, _, headers = fetch_dup(ng.port, nc_key, split("no-cache"))
        assert status == 200 and "x-cache" not in headers \
            and origin.hits == before + 1, (
                f"no-cache on either field-line must revalidate ({order}): "
                f"status={status}, headers={headers}, "
                f"hits={before}->{origin.hits}")

        ns_key = f"/cond/nostore-split-{order}"
        before = origin.hits
        status, _, headers = fetch_dup(ng.port, ns_key, split("no-store"))
        assert status == 200 and "x-cache" not in headers \
            and origin.hits == before + 1, (
                f"no-store split request must reach origin ({order}): "
                f"status={status}, headers={headers}")
        _, _, next_headers = fetch_raw(ng.port, ns_key)
        assert "x-cache" not in next_headers and origin.hits == before + 2, (
            f"no-store on either field-line must suppress storage ({order}): "
            f"headers={next_headers}, hits={before}->{origin.hits}")


def test_cache_control_delta_grammar(ng: Nginx, origin: Origin) -> None:
    """CACHE-CONTROL-DELTA-GRAMMAR: quoted delta-seconds are accepted, while a
    digit prefix followed by junk is rejected rather than treated as the
    prefix. Numeric bounds on repeated field-lines combine restrictively in
    either order."""
    for label, value, revalidates in (
            ("quoted", 'max-age="0"', True),
            ("junk", "max-age=0junk", False)):
        key = f"/cond/delta-{label}"
        fetch_raw(ng.port, key)                                   # prime
        before = origin.hits
        status, _, headers = fetch_raw(
            ng.port, key, headers={"Cache-Control": value})
        assert status == 200
        assert (origin.hits == before + 1) == revalidates, (
            f"{value!r} revalidation={origin.hits > before}, "
            f"expected {revalidates}: headers={headers}")
        assert ("x-cache" not in headers) == revalidates, (
            f"{value!r} cache verdict disagrees with grammar: {headers}")

    for order in ("restrictive-last", "restrictive-first"):
        key = f"/cond/delta-split-{order}"
        fetch_raw(ng.port, key)                                   # prime
        lines = [("Cache-Control", "max-age=600"),
                 ("Cache-Control", "max-age=0")]
        if order == "restrictive-first":
            lines.reverse()
        before = origin.hits
        status, _, headers = fetch_dup(ng.port, key, lines)
        assert status == 200 and "x-cache" not in headers \
            and origin.hits == before + 1, (
                f"the tightest max-age across field-lines must win ({order}): "
                f"status={status}, headers={headers}, "
                f"hits={before}->{origin.hits}")


def test_rfc1_request_max_age_zero_revalidates(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.1): a request max-age=0 (browser force-refresh) forces a
    revalidation — the cached entry is bypassed to the origin and refreshed."""
    fetch_raw(ng.port, "/cond/ma0")                                # prime
    _, _, hhit = fetch_raw(ng.port, "/cond/ma0")
    assert hhit.get("x-cache") == "HIT", "entry should be cached before refresh"
    before = origin.hits_for("/ma0")
    s, _, h = fetch_raw(ng.port, "/cond/ma0",
                        headers={"Cache-Control": "max-age=0"})
    assert s == 200, f"max-age=0 should still serve 200: {s}"
    assert "x-cache" not in h, "max-age=0 must revalidate at origin, not HIT"
    assert origin.hits_for("/ma0") == before + 1, "max-age=0 must reach the origin"


def test_rfc1_request_max_age_n(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.1): request max-age=N rejects an entry older than N seconds
    (revalidate at origin); a generous N still HITs the same entry."""
    fetch_raw(ng.port, "/cond/man")                                # prime
    time.sleep(2.2)
    before = origin.hits_for("/man")
    _s0, _, h0 = fetch_raw(ng.port, "/cond/man",
                          headers={"Cache-Control": "max-age=30"})
    assert h0.get("x-cache") == "HIT" and origin.hits_for("/man") == before, \
        f"max-age=30 on a ~2s entry should HIT: {h0}"
    s1, _, h1 = fetch_raw(ng.port, "/cond/man",
                          headers={"Cache-Control": "max-age=1"})
    assert s1 == 200 and "x-cache" not in h1, \
        f"max-age=1 on a ~2s entry must revalidate at origin: {h1}"
    assert origin.hits_for("/man") == before + 1, "tight max-age must reach the origin"


def test_rfc1_request_min_fresh(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.3): request min-fresh=N rejects an entry that will not stay
    fresh for at least N more seconds."""
    fetch_raw(ng.port, "/cond/mf")                                 # prime, fresh 30s
    before = origin.hits_for("/mf")
    _s0, _, h0 = fetch_raw(ng.port, "/cond/mf",
                          headers={"Cache-Control": "min-fresh=5"})
    assert h0.get("x-cache") == "HIT" and origin.hits_for("/mf") == before, \
        f"min-fresh=5 with ~30s left should HIT: {h0}"
    s1, _, h1 = fetch_raw(ng.port, "/cond/mf",
                          headers={"Cache-Control": "min-fresh=600"})
    assert s1 == 200 and "x-cache" not in h1, \
        f"min-fresh=600 with ~30s left must revalidate: {h1}"
    assert origin.hits_for("/mf") == before + 1, "unmet min-fresh must reach the origin"


def test_rfc1_request_max_stale(ng: Nginx, origin: Origin) -> None:
    """RFC-1 (§5.2.1.2): on a stale entry, a client sending max-age WITHOUT
    max-stale gets a revalidation; adding max-stale re-permits the stale serve.

    TTL-REVAL-RACE (2026-08-17, failed twice on shared CI runners): the entry
    has a 1s TTL. A fixed `time.sleep(1.5)` measures elapsed time from the
    TEST's clock, not from when the server actually saw the prime request --
    on a loaded runner the prime itself can take non-trivial wall-clock time,
    shrinking the real margin to well under 0.5s. Anchor the wait to the
    moment the prime response is OBSERVED, and wait past the TTL by a
    generous fixed SLACK on top of it -- not just past the TTL itself -- so
    that skew between "server started the TTL clock" and "client observed
    the response" cannot eat the whole margin the way it did before. This is
    a plain sleep (there is no system state to poll here: staleness is not
    independently observable from outside except by making the very request
    that then IS the assertion), so it is written as one rather than dressed
    up as wait_for(). The primary oracle is the ORIGIN HIT COUNT (did the
    request actually reach the origin to revalidate), not the x-cache header
    alone -- a re-primed entry can also read back as a fresh HIT with age=0,
    which is indistinguishable from "still fresh" if x-cache is the only
    signal.

    STALE-WINDOW-OVERSHOOT (2026-08-20, failed under both ASan lanes on an
    innocent PR): #379 fixed the too-SMALL lower margin above but only
    checked the lower bound. The stale window is FINITE -- it also has an
    upper bound where the entry expires outright and falls through to
    origin, which trips the very "must not hit origin" assertion this test
    is making. `sanitizer_time_scale()` returns 2.0 under ASan, so the sleep
    is `(ttl + slack) * scale`:
        non-ASan: (1.0 + 0.75) * 1.0 = 1.75s
        ASan:     (1.0 + 0.75) * 2.0 = 3.50s
    On /condst/ (default stale_mult 4 -> stale window 1s-4s) the ASan sleep
    of 3.5s left only 0.5s before the 4s expiry -- easily eaten by the
    prime request's own wall-clock time plus scheduling jitter on a loaded
    runner, so the entry EXPIRED instead of going STALE and the request fell
    through to origin. The wait must land INSIDE a window with margin on
    BOTH sides, not merely past a single deadline.

    Fix: use a dedicated location, /maxstale/, with stale_mult 8 (the
    module's max) instead of widening /condst/'s window out from under its
    other two consumers (test_rfc6_stale_conditional_full,
    test_p4_multi_directive_single_resolve). The proxied key is
    /maxstale/cond-max-ms: it keeps the "cond" substring origin.py requires
    to emit ETag/Last-Modified (dropping it would silently downgrade this
    test's coverage to a validator-less origin -- caught in review) while
    staying distinct from /cond-ms and /condst/'s other keys so this test's
    origin.hits_for() oracle is never shared with another test's traffic.
    That gives a stale window of 1s-8s:
        non-ASan sleep 1.75s -> 0.75s clear of the 1s lower bound,
                                 6.25s clear of the 8s upper bound
        ASan     sleep 3.50s -> 2.50s clear of the 1s lower bound,
                                 4.50s clear of the 8s upper bound
    Both lanes land comfortably inside the window with multi-second margin
    on each side. If ttl, slack or stale_mult ever change here, recompute
    both margins and keep them positive under the 2.0 ASan scale."""
    # "cond" in the proxied path is LOAD-BEARING: origin.py gates ETag /
    # Last-Modified emission on that substring (see the /maxstale/ location
    # comment in nginx_config.py), and this test's coverage previously
    # depended on the entry carrying validators. Assert it below rather than
    # merely assuming the substring worked.
    sp, _, hp = fetch_raw(ng.port, "/maxstale/cond-max-ms")        # prime, fresh 1s
    assert sp == 200 and hp.get("etag") == '"v11etag"', \
        f"prime must carry the origin's conditional validator: {sp} {hp}"
    # MAXSTALE-REFRESH-RACE (c1216, recurrence of s214): the max-stale STALE
    # serve below arms a background refresh of ITS key. Probing the no-max-stale
    # case on the same key lets that refresh finish first, so the probe reads a
    # correct fresh `HIT age: 0` and fails `"x-cache" not in h1`. The probe
    # gets its own key, primed with the first and so equally stale, which no
    # refresh ever touches: its revalidation reaching the origin is then the
    # only way its hit count moves. ("/cond-probe" shares no substring with
    # "/cond-max-ms", and hits_for() matches substrings.)
    probe = "/maxstale/cond-probe"
    sq, _, hq = fetch_raw(ng.port, probe)                           # prime, fresh 1s
    assert sq == 200 and hq.get("etag") == '"v11etag"', \
        f"probe prime must carry the origin's conditional validator: {sq} {hq}"
    ttl = 1.0
    slack = 0.75                    # generous margin: a long wait is cheap,
                                     # a flake is not -- see TTL-REVAL-RACE
    time.sleep((ttl + slack) * sanitizer_time_scale())
    before = origin.hits_for("/cond-max-ms")
    before_probe = origin.hits_for("/cond-probe")
    # max-stale present -> accept the stale copy. The STALE serve may arm one
    # probabilistic background refresh of this key (row
    # TEST-MAXSTALE-STALE-LEG-BG-RACE), so the oracle is x-cache first and the
    # origin count is bounded at before+1 (a synchronous revalidation would not
    # read STALE, so it still fails here).
    s0, b0, h0 = fetch_raw(ng.port, "/maxstale/cond-max-ms",
                           headers={"Cache-Control": "max-age=1, max-stale=30"})
    assert s0 == 200 and b0 and h0.get("x-cache") == "STALE", \
        f"max-stale must permit the stale serve: {s0} {h0}"
    assert origin.hits_for("/cond-max-ms") <= before + 1, \
        f"max-stale stale serve may arm at most one background refresh: {s0} {h0}"
    # same tight max-age but NO max-stale -> no stale tolerance -> revalidate
    s1, _, h1 = fetch_raw(ng.port, probe,
                          headers={"Cache-Control": "max-age=1"})
    assert origin.hits_for("/cond-probe") == before_probe + 1, \
        f"no-max-stale revalidation must hit origin: {s1} {h1}"
    assert s1 == 200 and "x-cache" not in h1, \
        f"max-age without max-stale must revalidate a stale entry: {h1}"


def test_p4_multi_directive_single_resolve(ng: Nginx, origin: Origin) -> None:
    """P4: the request Cache-Control header is resolved ONCE per request and read
    by every RFC-1 predicate (revalidate / only-if-cached / no-store / freshness
    bounds), instead of each predicate re-scanning the header list. Prove the one
    resolve feeds MULTIPLE predicates by exercising two different ones:

    (a) no-store predicate: a cold request with `Cache-Control: no-store, max-age=99`
        must reach origin AND not store the response, so the next plain GET is a
        MISS (origin hit again). This drives req_no_store off the same resolve
        that also parsed the max-age bound.
    (b) max-stale predicate: `Cache-Control: no-store, max-stale=30` on a stale
        entry serves the stale copy (max-stale honoured off the same resolve)."""
    # (a) no-store on a fresh cold key: not stored -> second GET re-hits origin.
    before = origin.hits_for("/p4-nostore")
    s0, _, _h0 = fetch_raw(ng.port, "/condst/p4-nostore",
                          headers={"Cache-Control": "no-store, max-age=99"})
    assert s0 == 200 and origin.hits_for("/p4-nostore") == before + 1, \
        f"no-store request must reach origin: {s0} hits={origin.hits_for('/p4-nostore')}"
    s1, _, h1 = fetch_raw(ng.port, "/condst/p4-nostore")           # plain GET
    assert s1 == 200 and h1.get("x-cache") != "HIT" \
        and origin.hits_for("/p4-nostore") == before + 2, \
        f"no-store must have suppressed storage -> second GET MISSes: {h1}"

    # (b) max-stale half of a combined directive on a stale entry.
    fetch_raw(ng.port, "/condst/p4-multi")                         # prime, fresh 1s
    time.sleep(1.3)                                                # now stale
    before = origin.hits_for("/p4-multi")
    s2, b2, h2 = fetch_raw(ng.port, "/condst/p4-multi",
                           headers={"Cache-Control": "no-store, max-stale=30"})
    assert s2 == 200 and b2 and h2.get("x-cache") == "STALE", (
        f"max-stale half of the combined directive must permit the stale "
        f"serve: {s2} {h2}")
    assert origin.hits_for("/p4-multi") == before, "combined-directive stale serve must not hit origin"


def test_rfc2_swr_duration_extends_stale(ng: Nginx, origin: Origin) -> None:
    """RFC-2: a response stale-while-revalidate=10 extends the stale window past
    the cache_turbo_stale_mult default (which would expire the 1s entry at ~2s
    on /swrdur2/, stale_mult 2; T3a), so the copy is still STALE-serveable at
    ~2.3s."""
    fetch_raw(ng.port, "/swrdur2/swrdur-x")                         # prime, fresh 1s
    time.sleep(2.3)                                                # > default 2s window (stale_mult 2)
    before = origin.hits_for("/swrdur-x")
    s, b, h = fetch_raw(ng.port, "/swrdur2/swrdur-x")
    assert s == 200 and b, f"SWR-extended entry should still serve: {s}"
    assert h.get("x-cache") == "STALE", \
        f"stale-while-revalidate must keep it serveable past the default: {h}"
    assert origin.hits_for("/swrdur-x") == before, "SWR stale serve (beta 1) must not hit origin"


def test_purge_method(ng: Nginx) -> None:
    """v14: a PURGE request drops that URI's entry; the next GET is a MISS."""
    import json
    fetch(ng.port, "/pg/x")                          # miss -> cached
    _, _, h = fetch(ng.port, "/pg/x")
    assert h.get("x-cache") == "HIT", "should be cached before PURGE"
    s, b, _ = fetch_raw(ng.port, "/pg/x", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    assert json.loads(b)["purged"] == 1, f"purge count: {b}"
    _, _, h2 = fetch(ng.port, "/pg/x")
    assert "x-cache" not in h2, "entry should be gone after PURGE (a MISS)"


def test_cor5_l1only_variant_purge(ng: Nginx, origin: Origin) -> None:
    """COR-5 (L1-only): a PURGE of an auto-Vary base URI must invalidate EVERY
    variant, not just the base key. With no L2 backend the module bumps the
    marker generation, orphaning every old-generation variant. Two language
    variants are primed (HIT), then one PURGE of the base must make BOTH miss."""
    import json
    en = {"Accept-Language": "en"}
    fr = {"Accept-Language": "fr"}
    # prime + confirm two distinct, independently-cached variants
    _, en0, _ = fetch(ng.port, "/cor5l1/p?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5l1/p?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"
    _, fr0, _ = fetch(ng.port, "/cor5l1/p?v=al", headers=fr)
    _, fr1, hf1 = fetch(ng.port, "/cor5l1/p?v=al", headers=fr)
    assert hf1.get("x-cache") == "HIT" and fr1 == fr0, "fr variant should cache"
    assert fr0 != en0, "en and fr must be distinct variant slots"
    # one PURGE of the base URI (no Accept-Language => base key)
    s, b, _ = fetch_raw(ng.port, "/cor5l1/p?v=al", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    assert json.loads(b)["purged"] >= 1, f"purge should report >=1: {b}"
    # BOTH variants must now miss to origin (new bodies)
    _, en2, he2 = fetch(ng.port, "/cor5l1/p?v=al", headers=en)
    assert "x-cache" not in he2 and en2 != en0, \
        f"en variant survived PURGE: X-Cache={he2.get('x-cache')} body={en2!r}"
    _, fr2, hf2 = fetch(ng.port, "/cor5l1/p?v=al", headers=fr)
    assert "x-cache" not in hf2 and fr2 != fr0, \
        f"fr variant survived PURGE: X-Cache={hf2.get('x-cache')} body={fr2!r}"


def test_cor5_l1only_variant_purge_gen_wrap(ng: Nginx, origin: Origin) -> None:
    """AUD-GEN1: the L1-only auto-Vary purge marker's generation is a
    one-byte counter (module.c marker_store). The 256th PURGE of the same
    base used to wrap the stored byte back to 0 -- the value ALSO used by a
    never-purged base -- so a variant purged exactly 256 times could resolve
    back to whatever was still resident under the pre-purge/never-purged
    key and resurrect as a live HIT. Runs the base through a real 256-purge
    cycle (the wrap boundary) and asserts the variant is still a genuine
    MISS afterward, not a resurrected stale HIT."""
    import json
    en = {"Accept-Language": "en"}
    # prime one variant so a marker (gen=0) exists for this base.
    _, en0, _ = fetch(ng.port, "/cor5l1/gen?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5l1/gen?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"
    # 256 PURGEs: #1..#255 bump the marker through the normal (non-wrapping)
    # range; #256 is the wrap (256 & 0xFF == 0, the defect boundary).
    for i in range(1, 257):
        s, b, _ = fetch_raw(ng.port, "/cor5l1/gen?v=al", method="PURGE")
        assert s == 200, f"PURGE #{i} status {s}"
        # Only #1 has a live variant to drop; #2.. bump the marker generation
        # with nothing resident, so they legitimately report 0. Assert the
        # count is present and well-formed rather than `>= 0`, which no
        # response can fail.
        purged = json.loads(b)["purged"]
        if i == 1:
            assert purged >= 1, f"PURGE #1 should drop the primed variant: {b}"
    # post-wrap: the variant must be a genuine MISS (fresh origin body), never
    # a HIT on the pre-purge #1 body that AUD-GEN1's wrap would resurrect.
    _, en2, he2 = fetch(ng.port, "/cor5l1/gen?v=al", headers=en)
    assert "x-cache" not in he2, \
        (f"AUD-GEN1: variant resolved as a HIT immediately after the 256th "
         f"PURGE (marker generation wrap) -- X-Cache={he2.get('x-cache')}")
    assert en2 != en0, (
        "AUD-GEN1: post-wrap body matches the pre-purge #1 body -- purged "
        "variant resurrected")


def test_cor5_redis_variant_purge(ng: Nginx, origin: Origin,
                                  redis: RedisServer) -> None:
    """COR-5 (Redis-backed): a PURGE of an auto-Vary base URI must drop every
    variant from BOTH tiers via the per-base variant-index set (SADD at store,
    SMEMBERS+DEL at purge). Two language variants are primed (HIT), then one
    PURGE of the base must make both miss to origin."""
    import json
    en = {"Accept-Language": "en"}
    fr = {"Accept-Language": "fr"}
    _, en0, _ = fetch(ng.port, "/cor5/p?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5/p?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"
    _, fr0, _ = fetch(ng.port, "/cor5/p?v=al", headers=fr)
    _, fr1, hf1 = fetch(ng.port, "/cor5/p?v=al", headers=fr)
    assert hf1.get("x-cache") == "HIT" and fr1 == fr0, "fr variant should cache"
    assert fr0 != en0, "en and fr must be distinct variant slots"
    s, b, _ = fetch_raw(ng.port, "/cor5/p?v=al", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    # The index held 2 variant members, so a purge that enumerated a complete
    # index must report both. COR5-PURGE-VARIDX-RACE: the variant-index SADD is
    # handed to the transport without waiting for the ack, so a PURGE issued
    # immediately after the HIT above can legitimately run SMEMBERS before the
    # second SADD lands. That is allowed to under-count ONLY if the reply says
    # so -- "complete":false is the module's wire contract for a degraded
    # enumeration. What must never happen is a short count reported as an
    # unqualified success, which is the silent-staleness defect: the operator
    # is told the purge succeeded while a variant keeps serving.
    #
    # Do NOT weaken this to `purged >= 1`. That deletes the oracle for the
    # invariant this test exists to prove (SADD at store, SMEMBERS+DEL at
    # purge) and would pass even with the index write removed entirely.
    reply = json.loads(b)
    if reply.get("complete", True):
        assert reply["purged"] >= 2, \
            f"purge reported complete but enumerated <2 variants: {b}"
    else:
        assert reply["purged"] >= 1, \
            f"degraded purge should still drop what it did enumerate: {b}"
    _, en2, he2 = fetch(ng.port, "/cor5/p?v=al", headers=en)
    assert "x-cache" not in he2 and en2 != en0, \
        f"en variant survived PURGE: X-Cache={he2.get('x-cache')} body={en2!r}"
    _, fr2, hf2 = fetch(ng.port, "/cor5/p?v=al", headers=fr)
    assert "x-cache" not in hf2 and fr2 != fr0, \
        f"fr variant survived PURGE: X-Cache={hf2.get('x-cache')} body={fr2!r}"


def test_cor5_varidx_selfheal_after_dropped_index_write(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """COR-5(b): a variant-index write DROPPED before the wire must self-heal.

    The defect (PR #379 run 32379308752, job 96459248737: `ERROR: purge should
    report >=2 variants: {"purged":1}`): the store path called tag_add() and
    threw the return value away, so a SADD refused by redis_launch() -- an
    armed S231 connect-backoff window, a failed connect -- left the object in
    L1 and L2 while the per-base variant-index set never learned about it. A
    later PURGE of the base enumerates that set with SMEMBERS, cannot see the
    variant, and reports success while the variant keeps serving a stale
    representation until its own TTL. Nothing anywhere said the write was lost.

    Scenario, on /cor5sh/ (cache_turbo_test_varidx_fail on):

      1. prime the `en` variant normally -- its index entry lands;
      2. prime the `fr` variant with X-Cache-Turbo-Test-Varidx-Drop: 1, so its
         SADD is skipped and the node is marked varidx_pending. The response
         still HITs from L1 -- nothing observable says the index is short;
      3. HIT the `fr` variant again with the drop header OFF. access_l1 finds
         varidx_pending, clears it and re-issues the SADD after unlocking;
      4. PURGE the base. It must now enumerate BOTH variants.

    ORACLE. The assertion is `purged >= 2` PLUS the reissues counter, not just
    the two post-purge misses: with the self-heal removed the base marker is
    still purged, so BOTH variants re-miss to origin anyway on a single-node
    box and the miss assertions alone stay green. `{"purged":N}` counts the
    SMEMBERS enumeration itself, which is the only thing the dropped write
    actually changes, and X-Cache-Turbo-Test-Varidx (drops/reissues) is the
    marker only this path emits.
    """
    import json
    en = {"Accept-Language": "en"}
    fr = {"Accept-Language": "fr"}
    fr_drop = {"Accept-Language": "fr", "X-Cache-Turbo-Test-Varidx-Drop": "1"}

    # 1. en variant, index write allowed through.
    _, en0, _ = fetch(ng.port, "/cor5sh/p?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5sh/p?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"

    # 2. fr variant, index write DROPPED. The object still caches -- that is
    #    the whole problem: the drop is invisible to the client.
    _, fr0, hf0 = fetch(ng.port, "/cor5sh/p?v=al", headers=fr_drop)
    drops0 = _varidx(hf0)["drops"]
    _, fr1, hf1 = fetch(ng.port, "/cor5sh/p?v=al", headers=fr)
    assert hf1.get("x-cache") == "HIT" and fr1 == fr0, \
        "fr variant should cache even though its index write was dropped"
    assert fr0 != en0, "en and fr must be distinct variant slots"
    assert _varidx(hf1)["drops"] > drops0, \
        f"the dropped index write was not detected: {hf0.get('x-cache-turbo-test-varidx')!r}"

    # 3. the HIT at step 2 (drop header absent) is itself the self-heal
    #    trigger: it found varidx_pending set. Take one more HIT so the
    #    re-issue counter is readable on a response we have in hand.
    _, _, hf2 = fetch(ng.port, "/cor5sh/p?v=al", headers=fr)
    assert _varidx(hf2)["reissues"] >= 1, \
        ("self-heal never re-issued the dropped index write: "
         f"{hf2.get('x-cache-turbo-test-varidx')!r}")

    # 4. the index must now list BOTH variants.
    s, b, _ = fetch_raw(ng.port, "/cor5sh/p?v=al", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    assert json.loads(b)["purged"] >= 2, \
        (f"self-heal did not restore the fr variant to the index: {b} "
         "(purged==1 means SMEMBERS saw only the en variant)")

    _, en2, he2 = fetch(ng.port, "/cor5sh/p?v=al", headers=en)
    assert "x-cache" not in he2 and en2 != en0, "en variant survived PURGE"
    _, fr3, hf3 = fetch(ng.port, "/cor5sh/p?v=al", headers=fr)
    assert "x-cache" not in hf3 and fr3 != fr0, "fr variant survived PURGE"


def test_cor5_purge_reports_degraded_enumeration(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """c-1: `{"purged":N}` must distinguish a COMPLETE SMEMBERS enumeration
    from a DEGRADED one instead of silently under-reporting while still
    returning 200.

    This is a REPORTING defect only -- staleness itself is already covered
    by the marker delete in purge_auto_vary regardless of what SMEMBERS saw,
    so this test does not re-check post-purge misses (test_cor5_redis_variant_
    purge and the self-heal test above already do). What it checks is that an
    operator scripting on `purged` can tell "the index set was short a
    variant when I enumerated it" from "the index set genuinely held every
    variant" -- the two cases used to be wire-identical.

    Uses the SAME fault injection as the self-heal test
    (X-Cache-Turbo-Test-Varidx-Drop on /cor5sh/), but WITHOUT the healing HIT
    the self-heal test takes afterward -- the dropped variant's
    varidx_pending bit is still armed and un-reissued at PURGE time, which is
    exactly the state that leaves SMEMBERS short a variant.

    ORACLE: the reply must carry "complete":false when a drop is
    outstanding, and must NOT carry "complete":false (a fully-enumerated
    purge, the normal case) when every variant's index write reached the
    wire. The mutation that breaks this test: deleting the
    `tp->is_auto_vary && tp->pending_at_launch != 0` check (or hardcoding it
    false) in ngx_http_cache_turbo_tag_purge_complete -- every purge would
    then report unconditionally as if complete, which is precisely the
    silent-under-report defect this item exists to close.
    """
    import json
    en = {"Accept-Language": "en"}
    fr = {"Accept-Language": "fr"}
    fr_drop = {"Accept-Language": "fr", "X-Cache-Turbo-Test-Varidx-Drop": "1"}

    # Use a URI distinct from /cor5sh/p to avoid any state the self-heal test
    # (which runs earlier against the same location) leaves behind.
    _, en0, _ = fetch(ng.port, "/cor5sh/degraded?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5sh/degraded?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"

    # fr variant primed with the index SADD dropped, and NOT healed before
    # the purge below (no follow-up HIT without the drop header) -- the
    # index set is missing this variant when SMEMBERS runs.
    #
    # The drops counter is bumped from the BODY filter, which runs after the
    # header filter has already stamped X-Cache-Turbo-Test-Varidx onto this
    # SAME response -- so hf0 (the drop request's own response) still reads
    # the pre-drop count. Read it off a SECOND request instead, same as the
    # self-heal test's drops0/hf1 pair: any request against this zone (a
    # plain miss/HIT elsewhere on /cor5sh/) sees the bumped counter because
    # it is zone-, not response-, scoped.
    _, _fr0, _ = fetch(ng.port, "/cor5sh/degraded?v=al", headers=fr_drop)
    _, _, hf_confirm = fetch(ng.port, "/cor5sh/degraded-confirm?v=al",
                              headers=en)
    drops0 = _varidx(hf_confirm)["drops"]
    assert drops0 >= 1, f"fault injection did not record a drop: {hf_confirm}"

    s, b, _ = fetch_raw(ng.port, "/cor5sh/degraded?v=al", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    reply = json.loads(b)
    assert reply["purged"] >= 1, f"purge should still report the seen variant: {b}"
    assert reply.get("complete") is False, \
        (f"PURGE with an outstanding, un-healed varidx drop must report "
         f"complete:false -- got {b}")

    # Heal the drop before the baseline check below: pending_at_launch is a
    # ZONE-scoped drops/reissues gap (see the purge.c comment), so an
    # unrelated outstanding drop anywhere in the zone -- including the one
    # this test itself just made -- would otherwise make every subsequent
    # purge in this zone read degraded too, which is correct behaviour but
    # would make the baseline assertion below meaningless (it needs a
    # genuinely gap-free zone to prove "complete" is not unconditional).
    # A HIT on the dropped fr variant WITHOUT the drop header is the same
    # self-heal trigger the COR-5(b) test uses: it finds varidx_pending set,
    # clears it and re-issues the SADD.
    # (matches the COR-5(b) test's own step 2->3 shape: the HIT that FINDS
    # varidx_pending set is the one that consumes it and launches the
    # re-issue, but the reissues counter this SAME response's header filter
    # stamps was read before that launch -- so it reports on the NEXT hit.)
    fetch(ng.port, "/cor5sh/degraded?v=al", headers=fr)
    _, _, hf_heal = fetch(ng.port, "/cor5sh/degraded?v=al", headers=fr)
    counts = _varidx(hf_heal)
    assert counts["reissues"] >= counts["drops"], \
        f"self-heal did not catch up before the baseline check: {counts}"

    # ORDERING DEPENDENCY: test_cor5_purge_reports_inflight_index_write must
    # not have run yet in this zone. That test arms X-Cache-Turbo-Test-Varidx-Hold
    # with no corresponding decrement, permanently pinning varidx_inflight >= 1.
    # The enforcement point is the straight-line call order in run_all()
    # (ci/tools/test_runtime.py), which calls this test before the inflight one
    # and carries its own load-bearing-order comment -- not file order, and not
    # a collection order: there is no pytest collection or shuffle here. If the
    # two calls are ever swapped, the inflight gate below times out
    # unconditionally, so the gate's failure message names this cause.

    # Baseline (no outstanding drop anywhere in the zone): a fully-enumerated
    # purge must NOT claim degraded.
    en_full = {"Accept-Language": "en"}
    fr_full = {"Accept-Language": "fr"}
    _, g0, _ = fetch(ng.port, "/cor5sh/full?v=al", headers=en_full)
    _, g1, hg1 = fetch(ng.port, "/cor5sh/full?v=al", headers=en_full)
    assert hg1.get("x-cache") == "HIT" and g1 == g0, "en variant should cache"
    _, h0, _ = fetch(ng.port, "/cor5sh/full?v=al", headers=fr_full)
    _, h1, hh1 = fetch(ng.port, "/cor5sh/full?v=al", headers=fr_full)
    assert hh1.get("x-cache") == "HIT" and h1 == h0, "fr variant should cache"

    # drops/reissues alone is necessary but NOT sufficient: purge.c's
    # completeness snapshot (tp->pending_at_launch in ngx_http_cache_turbo_purge.c) is
    # varidx_inflight + varidx_drops - varidx_reissues. The SADDs redis_launch()
    # just accepted for the two /cor5sh/full fetches above are not drops and
    # never touch drops/reissues, yet until L2 acks them (op_done) the index
    # set the PURGE below is about to SMEMBERS may still be short a variant --
    # exactly the false "degraded" this baseline is meant to rule out. This
    # gate must run here, after that priming (it is what launches the
    # inflight writes -- polling any earlier only drains unrelated, already-
    # settled work) and immediately before the PURGE (the last point that can
    # still observe writes the priming caused). Poll a SEPARATE, later
    # request rather than either /cor5sh/full response: the varidx header is
    # stamped by the header filter before the body filter's store path (and
    # redis.c) increment inflight, so a fetch cannot report the increment it
    # itself caused -- same skew the drops0/hf_confirm pair above already
    # works around. The counter is zone-scoped, so this later, unrelated
    # confirm request observes it correctly.
    #
    # The confirm URI is re-primed and asserted HIT immediately below. The
    # re-prime is not itself inert: if the entry had expired, its MISS is a
    # storing fetch that adds one varidx_inflight of its own. That is fine --
    # this is a zone-quiescence gate, not a "drain exactly the /cor5sh/full
    # writes" gate, so it drains that write too.
    #
    # What makes the *polls* inert is varidx_pending, not the HIT status: a
    # fresh HIT on a node with the pending bit armed does launch a re-issue.
    # This location is never fetched with the drop header, so the bit is never
    # set here; it also self-limits, clearing atomically on the first
    # consuming hit.
    _, confirm0, _ = fetch(ng.port, "/cor5sh/degraded-confirm?v=al",
                            headers=en)
    _, confirm1, hconfirm1 = fetch(ng.port, "/cor5sh/degraded-confirm?v=al",
                                    headers=en)
    assert hconfirm1.get("x-cache") == "HIT" and confirm1 == confirm0, \
        (f"degraded-confirm must be a fresh HIT before the inflight gate "
         f"(varidx_pending is not armed here, so the HIT suppresses re-issues) -- "
         f"got {hconfirm1}")

    # timeout=5.0: wait_for scales the timeout by sanitizer_time_scale()
    # (2.0 under ASan), so 5.0 becomes 10s -- ample headroom for drain latency.
    # Normal draining takes milliseconds when SADDs are acked; this bound only
    # has to cover slow L2 replication, not hung connections. The cache_turbo_valid
    # 30s TTL is not the binding constraint (an expired poll would just become a
    # storing MISS and the gate would converge one interval later), but it is an
    # observable interaction if L2 latency demands raising this timeout later.
    # last[0] carries the gate's final observation into the failure message, so
    # the number reported is the one the gate actually gave up on rather than a
    # fresh sample taken afterwards.
    last = [-1]

    def _drained() -> bool:
        last[0] = _varidx(fetch(ng.port, "/cor5sh/degraded-confirm?v=al",
                                 headers=en)[2])["inflight"]
        return last[0] == 0

    assert wait_for(_drained, timeout=5.0), (
        f"varidx_inflight never drained to 0 (last observed "
        f"{last[0]}) -- zone not quiescent for baseline. Most likely "
        f"cause: test_cor5_purge_reports_inflight_index_write ran before this "
        f"test in the same zone. Its Hold fault increments varidx_inflight and "
        f"deliberately never decrements it, pinning the counter permanently, so "
        f"this gate can never drain. run_all() in ci/tools/test_runtime.py "
        f"orders this test first; check that ordering before suspecting a "
        f"module regression."
    )

    s2, b2, _ = fetch_raw(ng.port, "/cor5sh/full?v=al", method="PURGE")
    assert s2 == 200, f"PURGE status {s2}"
    reply2 = json.loads(b2)
    assert reply2["purged"] >= 2, f"purge should report both variants: {b2}"
    assert reply2.get("complete") is not False, \
        (f"a fully-enumerated purge (no outstanding drop) must not report "
         f"complete:false -- got {b2}")


def test_cor5_purge_reports_inflight_index_write(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """COR5-PURGE-VARIDX-RACE: a PURGE racing an UNACKNOWLEDGED variant-index
    write must not report an unqualified success.

    The defect (ci-deep run 32872819700, asan-soak iteration 5/8:
    `AssertionError: purge should report >=2 variants: {"purged":1}`): the
    store path calls tag_add(), which returns NGX_OK the moment
    redis_launch() hands the op to the transport -- on the keepalive path
    that is an ngx_post_event(), so the SADD bytes have not reached the
    socket yet, let alone been acked. The response is finalized and sent on
    THAT event-loop turn; the SADD goes out on a later one. A client that
    issues a PURGE immediately after seeing its HIT can therefore run
    SMEMBERS before the second variant's SADD lands, drop one variant of
    two, and be told {"purged":1} as a success while the other keeps
    serving until its own TTL.

    varidx_drops cannot see this: the write was NOT dropped. It reached the
    transport. That is why varidx_inflight exists as a third counter, and
    why this test is distinct from
    test_cor5_purge_reports_degraded_enumeration above (which injects a real
    drop and exercises the drops/reissues gap).

    ORACLE: with an index write outstanding, the reply must carry
    "complete":false. The mutation that breaks this test: removing the
    varidx_inflight term from pending_at_launch in purge.c -- the purge then
    reports as if complete while the index set is demonstrably short a
    variant, which is precisely the silent-staleness defect.

    Runs LAST among the /cor5sh/ purge assertions on purpose: the hold fault
    models a write that is never acknowledged, so the zone-scoped gap it
    opens is permanent and would make any later "complete" baseline in this
    zone unprovable.
    """
    import json
    en = {"Accept-Language": "en"}
    fr_hold = {"Accept-Language": "fr", "X-Cache-Turbo-Test-Varidx-Hold": "1"}

    _, en0, _ = fetch(ng.port, "/cor5sh/inflight?v=al", headers=en)
    _, en1, he1 = fetch(ng.port, "/cor5sh/inflight?v=al", headers=en)
    assert he1.get("x-cache") == "HIT" and en1 == en0, "en variant should cache"

    # Prime the fr variant with its index SADD held in flight: the object is
    # resident and serving, the index set does not list it.
    _, fr0, _ = fetch(ng.port, "/cor5sh/inflight?v=al", headers=fr_hold)
    assert fr0 != en0, "en and fr must be distinct variant slots"

    # Same reason as the degraded test: the counter is bumped from the BODY
    # filter, after the header filter already stamped this response's own
    # counts -- read it off a SECOND request against the same zone.
    _, _, h_confirm = fetch(ng.port, "/cor5sh/inflight-confirm?v=al",
                            headers=en)
    counts = _varidx(h_confirm)
    assert counts.get("inflight", 0) >= 1, \
        f"fault injection did not record an in-flight index write: {counts}"

    s, b, _ = fetch_raw(ng.port, "/cor5sh/inflight?v=al", method="PURGE")
    assert s == 200, f"PURGE status {s}"
    reply = json.loads(b)
    assert reply.get("complete") is False, \
        (f"PURGE racing an unacknowledged variant-index write must report "
         f"complete:false rather than a silent short count -- got {b}")


def _varidx(headers: dict) -> dict:
    """Parse X-Cache-Turbo-Test-Varidx ("drops=<n>,reissues=<n>,inflight=<n>",
    TEST_FAULTS only) into ints. A MISSING header is a hard failure, never a
    silent zero -- a test-only counter that vanished would otherwise read as
    "nothing happened" and turn every assertion above into a tautology."""
    raw = headers.get("x-cache-turbo-test-varidx")
    assert raw, "X-Cache-Turbo-Test-Varidx header absent (non-TEST_FAULTS build?)"
    out = {}
    for field in raw.split(","):
        k, _, v = field.partition("=")
        out[k.strip()] = int(v)
    assert "drops" in out and "reissues" in out and "inflight" in out, \
        f"malformed varidx header: {raw!r}"
    return out


def test_tagidx_purge_reports_degraded_after_dropped_index_write(
        ng: Nginx, origin: Origin, redis: RedisServer) -> None:
    """SILENT-INDEX-DROP option (c) for the L9 tag index: a purge-by-tag must
    report "complete":false once this zone has an outstanding tag-index drop,
    instead of reporting plain success while a still-resident object keeps
    serving stale.

    Option (a) (test_l9_tag_index_drop_is_observable below) made the drop
    OBSERVABLE in the admin counter. It did not change the purge REPLY, so the
    live defect stayed: an operator issues a purge-by-tag, gets
    {"purged":N} with no error, and a variant that was never indexed keeps
    being served until its TTL. The wire could not distinguish "I enumerated
    everything" from "I enumerated what the index happened to list".

    Option (b) (re-issue on a later hit, as COR-5(b) does for the variant
    index) is deliberately NOT implemented for tags and this test does not
    assume it: the tag set comes from a cache_turbo_tag COMPLEX VALUE
    evaluated against the ORIGIN RESPONSE in the body filter, so a later cache
    hit has no upstream to re-derive it from and a re-issue would index the
    object under the WRONG tags. Hence there is no tag_index_reissues counter
    and the gap never closes on its own -- once this zone drops a tag-index
    write, every subsequent purge-by-tag in it honestly reports degraded.

    ORDERING IS LOAD-BEARING: tag_index_drops only ever increases and is
    ZONE-scoped, so the clean "complete absent" leg MUST run BEFORE the fault
    is injected. Reversing the two legs would make the clean leg unsatisfiable
    and is not a flake but a permanent red.

    MUTATION THIS CATCHES: restoring the `tp->is_auto_vary &&` conjunct in
    ngx_http_cache_turbo_tag_purge_complete (purge.c), or dropping the
    pending_at_launch snapshot in ngx_http_cache_turbo_admin_purge_tag
    (admin.c), makes the degraded leg report a bare {"purged":N} and this test
    goes red there while the clean leg stays green.
    """
    import json
    drop_hdr = {"X-Cache-Turbo-Test-Varidx-Drop": "1"}
    tag = "tagidxdrop-t1"
    # Mirrors areas/l2.py's tag_key(name, prefix): <prefix>tag:<name>. Inlined
    # rather than imported -- areas are siblings loaded as `areas.*` by
    # test_runtime.py and do not import each other. /tagidxdrop/ is configured
    # with its own redis prefix (tvd:) so this cannot collide with ct:tag:*.
    tag_set_key = f"tvd:tag:{tag}"

    # ---- Leg 1 (MUST come first): healthy purge does NOT claim degraded.
    # No fault armed anywhere in this zone yet, so tag_index_drops is still 0
    # and the reply must be byte-compatible with the pre-change contract.
    # TAG-CAP-SILENT-DROP: pending_at_launch now sums tag_index_drops AND
    # tag_cap_drops (both feed the same "complete":false decision -- see
    # admin.c's ngx_http_cache_turbo_admin_purge_tag), so leg 1 needs BOTH
    # at zero. tag_cap_drops is expected to be 0 here: the cap-overflowing
    # L2 tests (test_l2_tag_truncation_warns, test_l2_tag_cap_and_dedup,
    # test_l2_tag_cap_purge_reports_degraded) all still run before this one
    # in run_all() -- the first two overflow /l2tcap/'s cap on `main` itself.
    # If a future test moves the cap onto `main` before this point, THAT
    # is the bug this assertion is designed to catch, not something to
    # relax by dropping this check.
    assert _admin_stat(ng, "tag_index_drops") == 0, \
        ("this test must observe a zone with no prior tag-index drop; a "
         "non-zero count here means an earlier test in this zone injected "
         "one and leg 1 can no longer be satisfied (see ORDERING above)")
    assert _admin_stat(ng, "tag_cap_drops") == 0, \
        ("this test must observe a zone with no prior tag-cap drop; a "
         "non-zero count here means an earlier test overflowed cache_turbo_"
         "tag's MAX_TAGS cap on THIS zone (`main`) and leg 1 can no longer "
         "be satisfied (see ORDERING above)")

    s, b, _ = fetch(ng.port, "/tagidxdrop/clean1")
    assert s == 200 and b, f"clean prime failed: {s} {b!r}"
    assert wait_for(lambda: redis.cli("SCARD", tag_set_key) == "1"), \
        "cleanly-stored object should be listed in its tag set"

    s, b, _ = fetch(ng.port, f"/_cache_l2tvd?tag={tag}", method="POST")
    assert s == 200, f"clean tag purge status {s}"
    reply = json.loads(b)
    assert reply["purged"] == 1, f"clean purge should report 1: {b}"
    assert "complete" not in reply, \
        (f"a fully-enumerated purge must not carry the additive 'complete' "
         f"field at all (backward compatibility): {b}")

    # ---- Leg 2: inject a real dropped tag-index write, then purge.
    s, b0, _ = fetch(ng.port, "/tagidxdrop/dropped", headers=drop_hdr)
    assert s == 200 and b0, f"dropped-index prime failed: {s} {b0!r}"
    # The object caches anyway -- that IS the defect being reported on.
    s, b1, h1 = fetch(ng.port, "/tagidxdrop/dropped", headers=drop_hdr)
    assert s == 200 and h1.get("x-cache") == "HIT" and b1 == b0, \
        "object should still cache even though its tag-index write was dropped"
    assert _admin_stat(ng, "tag_index_drops") >= 1, \
        "fault injection did not record a tag-index drop"

    # Also store a cleanly-indexed object under the same tag, so the purge has
    # something to enumerate and "purged" stays meaningful -- the point is that
    # the count is SHORT, not that it is zero.
    s, b2, _ = fetch(ng.port, "/tagidxdrop/alsotagged")
    assert s == 200 and b2, f"second clean prime failed: {s} {b2!r}"
    assert wait_for(lambda: redis.cli("SCARD", tag_set_key) == "1"), \
        "only the cleanly-stored object should be in the tag set"

    s, b, _ = fetch(ng.port, f"/_cache_l2tvd?tag={tag}", method="POST")
    assert s == 200, f"degraded tag purge status {s}"
    reply = json.loads(b)
    assert reply.get("complete") is False, \
        (f"purge-by-tag must report 'complete':false while a tag-index drop "
         f"is outstanding in this zone -- otherwise it claims success while "
         f"/tagidxdrop/dropped keeps serving stale: {b}")

    # The unindexed object is exactly what the degraded report is warning
    # about: the purge could not reach it, and it is STILL SERVING.
    s, b3, h3 = fetch(ng.port, "/tagidxdrop/dropped")
    assert s == 200 and h3.get("x-cache") == "HIT" and b3 == b0, \
        ("the dropped-index object should have survived the purge -- if it "
         "did not, the tag index was not actually short and this test is no "
         "longer exercising the degraded case")



def test_l9_tag_index_drop_is_observable(ng: Nginx, origin: Origin,
                                         redis: RedisServer) -> None:
    """SILENT-INDEX-DROP option (a): the L9 purge-by-tag index write
    (tag_add/tag_add_many for cache_turbo_tag) is fire-and-forget the same
    way the COR-5(b) variant-index SADD is (see
    test_cor5_varidx_selfheal_after_dropped_index_write above), but until now
    the store site did not even inspect the return value -- a write dropped
    before the wire (armed S231 connect-backoff, failed connect, alloc
    failure) left the object cached while the tag set silently never learned
    about it, and a later purge-by-tag would report success while leaving
    that object stale until its own TTL. Nothing counted it and nothing
    logged it.

    This item is observability ONLY -- unlike COR-5(b) there is no self-heal
    (no per-node pending bit, no natural re-issue point for a tag write), so
    the oracle here is the zone's tag_index_drops admin counter, not a
    "purged" enumeration count. /tagidxdrop/ reuses the COR-5(b) fault
    injection (cache_turbo_test_varidx_fail / X-Cache-Turbo-Test-Varidx-Drop)
    against a cache_turbo_tag location instead of an auto-Vary one -- own
    redis prefix (tvd:) so the injected drop cannot perturb ct:tag:* counts
    other L2 tests assert exact values on. Reads land on /_cache (zone
    `main`), the same admin endpoint test_sie_serves_counter etc. use.

    MUTATION THIS CATCHES: reverting the filters.c change back to discarding
    tag_add()/tag_add_many()'s return value (or dropping the counter bump)
    makes tag_index_drops never move and this test goes red on the positive
    leg while the clean-store negative control stays green -- proving the
    delta is pinned to an actual dropped write, not to every tagged store."""
    drop_hdr = {"X-Cache-Turbo-Test-Varidx-Drop": "1"}

    # Positive leg: the tag-index write is dropped before the wire.
    before = _admin_stat(ng, "tag_index_drops")
    s0, b0, _h0 = fetch(ng.port, "/tagidxdrop/p1", headers=drop_hdr)
    assert s0 == 200 and b0, f"prime (dropped) failed: {s0} {b0!r}"
    # Object still caches -- that is the whole defect: the drop is invisible
    # to the client. The counter is zone-scoped, so read it off a second
    # request against the same zone rather than this response's own headers
    # (see the drops0/hf1 pattern in the COR-5(b) self-heal test above).
    s1, b1, h1 = fetch(ng.port, "/tagidxdrop/p1", headers=drop_hdr)
    assert s1 == 200 and h1.get("x-cache") == "HIT" and b1 == b0, \
        "tagged object should still cache even though its index write was dropped"
    after = _admin_stat(ng, "tag_index_drops")
    assert after - before >= 1, \
        (f"tag_index_drops did not move for a dropped L9 index write: "
         f"{before} -> {after}")

    # Negative control: a clean store (drop header absent) on a DIFFERENT
    # key/tag must NOT move the counter. Distinct key from the positive leg
    # so this fetch cannot itself hit the already-primed dropped entry.
    before2 = _admin_stat(ng, "tag_index_drops")
    s2, b2, _ = fetch(ng.port, "/tagidxdrop/p2")
    assert s2 == 200 and b2, f"clean prime failed: {s2} {b2!r}"
    after2 = _admin_stat(ng, "tag_index_drops")
    assert after2 == before2, \
        (f"tag_index_drops moved on a clean store with no fault armed: "
         f"{before2} -> {after2}")


def test_cache_and_purge_respect_access_control(ng: Nginx) -> None:
    """A cached GET and PURGE must run after allow/deny. Both locations share
    one cache key, proving the denied request cannot serve or delete the entry
    that the allowed location primed."""
    key = f"acl-{time.time_ns()}"
    seed = f"/acl-seed/x?k={key}"
    denied = f"/acl-denied/x?k={key}"

    _, body, _ = fetch(ng.port, seed)
    _, hit_body, hh = fetch(ng.port, seed)
    assert hh.get("x-cache") == "HIT" and hit_body == body, \
        "failed to prime shared access-control test entry"

    s, _, hd = fetch(ng.port, denied)
    assert s == 403, f"denied cached GET returned {s}, expected 403"
    assert "x-cache" not in hd, "denied GET was served from cache"

    s, _, _ = fetch_raw(ng.port, denied, method="PURGE")
    assert s == 403, f"denied PURGE returned {s}, expected 403"

    _, body_after, ha = fetch(ng.port, seed)
    assert ha.get("x-cache") == "HIT" and body_after == body, \
        "denied PURGE deleted the protected cache entry"


def test_bypass(ng: Nginx) -> None:
    """v9: cache_turbo_bypass skips the lookup (forces origin) but still stores,
    so a bypassing request refreshes the entry."""
    _, b0, h0 = fetch(ng.port, "/bp/x")
    assert "x-cache" not in h0, "first should miss"
    _, b1, h1 = fetch(ng.port, "/bp/x")
    assert h1.get("x-cache") == "HIT" and b1 == b0, "second should HIT"
    # bypass: must go to origin (new body), not served from cache
    _, b2, h2 = fetch(ng.port, "/bp/x?nocache=1")
    assert "x-cache" not in h2, "bypass should not be served from cache"
    assert b2 != b1, "bypass should hit the origin (fresh body)"
    # the bypass refreshed the entry: a plain read now returns the bypass body
    _, b3, h3 = fetch(ng.port, "/bp/x")
    assert h3.get("x-cache") == "HIT" and b3 == b2, \
        "bypass should have refreshed the cached entry"


def test_bypass_uri(ng: Nginx) -> None:
    """v15: cache_turbo_bypass_uri gives a DIY user the preset segment-boundary
    URI matcher without a preset. A matching prefix bypasses (origin, never
    captured, X-CT-Status=BYPASS); a non-boundary continuation ("/bu/panel-x")
    does NOT match and caches normally; an unlisted URI caches. This is the gap
    a plain nginx `location` prefix cannot close (it anchors at position 0 and
    has no '/'-or-'.' boundary check)."""
    # exact segment match -> bypass
    _, _, h = fetch(ng.port, "/bu/panel")
    assert h.get("x-ct-status") == "BYPASS", \
        f"/bu/panel must bypass (exact segment), got {h.get('x-ct-status')}"
    # boundary continuation -> still bypass ("/bu/panel/sub", "/bu/panel.json")
    _, _, h = fetch(ng.port, "/bu/panel/sub")
    assert h.get("x-ct-status") == "BYPASS", \
        f"/bu/panel/sub must bypass (segment boundary '/'), got {h.get('x-ct-status')}"
    _, _, h = fetch(ng.port, "/bu/panel.json")
    assert h.get("x-ct-status") == "BYPASS", \
        f"/bu/panel.json must bypass (segment boundary '.'), got {h.get('x-ct-status')}"
    # trailing-slash needle: any continuation is inside the subtree
    _, _, h = fetch(ng.port, "/bu/admin/users")
    assert h.get("x-ct-status") == "BYPASS", \
        f"/bu/admin/users must bypass, got {h.get('x-ct-status')}"

    # NON-boundary continuation -> NOT a match -> caches. This is the whole point
    # of the segment matcher: "/bu/panel-x" is a different resource from "/bu/panel".
    _, _, h0 = fetch(ng.port, "/bu/panel-x")
    assert h0.get("x-ct-status") == "MISS", \
        f"/bu/panel-x must NOT match /bu/panel (letters continue), got {h0.get('x-ct-status')}"
    _, _, h1 = fetch(ng.port, "/bu/panel-x")
    assert h1.get("x-ct-status") == "HIT", \
        f"/bu/panel-x must cache (not bypassed), got {h1.get('x-ct-status')}"

    # an entirely unlisted URI caches normally
    _, _, h0 = fetch(ng.port, "/bu/public")
    assert h0.get("x-ct-status") == "MISS", "unlisted URI first fetch MISS"
    _, _, h1 = fetch(ng.port, "/bu/public")
    assert h1.get("x-ct-status") == "HIT", \
        f"unlisted /bu/public must cache, got {h1.get('x-ct-status')}"


def test_bypass_flood_counts_match_origin(ng: Nginx, origin: Origin) -> None:
    """HG-CARD-BYPASS-FLOOD: N bypassed requests are exactly N origin requests
    and exactly N `bypasses` counter increments -- the cache neither absorbs
    nor stores them, which is why the README tells operators to rate-limit
    bypassed locations (limit_req/limit_conn) at the origin side.

    /bypcard/ (private zone bypcardz, own admin endpoint so the deltas are not
    polluted by `main`) bypasses /bypcard/panel by URI. N requests go to the
    SAME bypassed URL (a cache would have absorbed all but the first) plus
    N unique bypassed URLs. A control URI under the same location is
    cacheable: it must not move the counter and must reach the origin once.
    The zone must hold no entry afterwards (bypass never stores).

    NEGATIVE CONTROL: a config where the bypass does not engage (the
    cache_turbo_bypass_uri prefix dropped) or a counter oracle off by one goes
    red -- see the PR body for the observed runs."""
    ep = "/_cache_bypcard"
    n = 40
    by0 = _admin_stat(ng, "bypasses", ep)
    ent0 = _admin_stat(ng, "entries", ep)
    tag = f"{time.time():.6f}"
    base = origin.hits_for("/panel/bf-")
    base_pub = origin.hits_for(f"/public/bf-{tag}")

    for i in range(n):
        s, _, h = fetch(ng.port, "/bypcard/panel/bf-same")
        assert s == 200 and h.get("x-ct-status") == "BYPASS", \
            f"same-URL bypass {i}: {s} {h.get('x-ct-status')}"
    for i in range(n):
        s, _, h = fetch(ng.port, f"/bypcard/panel/bf-{tag}-{i}")
        assert s == 200 and h.get("x-ct-status") == "BYPASS", \
            f"unique bypass {i}: {s} {h.get('x-ct-status')}"

    assert _admin_stat(ng, "bypasses", ep) - by0 == 2 * n, \
        f"bypasses delta {_admin_stat(ng, 'bypasses', ep) - by0} != {2 * n}"
    assert origin.hits_for("/panel/bf-") - base == 2 * n, \
        f"origin delta {origin.hits_for('/panel/bf-') - base} != {2 * n}"
    assert _admin_stat(ng, "entries", ep) == ent0, \
        "a bypassed request left a cache node behind (bypass must never store)"

    # Control: a cacheable URI in the same location is a plain MISS then HIT,
    # one origin request, and does not touch the bypass counter.
    pub = f"/bypcard/public/bf-{tag}"
    _, _, h0 = fetch(ng.port, pub)
    _, _, h1 = fetch(ng.port, pub)
    assert h0.get("x-ct-status") == "MISS" and h1.get("x-ct-status") == "HIT", \
        f"control not cached: {h0.get('x-ct-status')} {h1.get('x-ct-status')}"
    assert origin.hits_for(f"/public/bf-{tag}") - base_pub == 1, \
        "control URI should reach the origin exactly once"
    assert _admin_stat(ng, "bypasses", ep) - by0 == 2 * n, \
        "a cacheable request moved the bypasses counter"


def test_bypass_store_flood_bounded(ng: Nginx, origin: Origin) -> None:
    """HG-CARD-BYPASS-STORE-FLOOD: plain `cache_turbo_bypass` (predicate form)
    skips the lookup but still stores/refreshes the entry, unlike
    cache_turbo_bypass_uri. So N bypassed requests are exactly N origin
    requests and N `bypasses` increments, while zone growth is bounded by the
    number of DISTINCT keys, never by the request count.

    /bypstore/ (private zone bypstorez, own admin endpoint) bypasses on
    ?nocache=1. (a) N requests to ONE URL: all BYPASS, bypasses +N, origin +N,
    entries +1. (b) a plain read of that URL is a HIT carrying the last bypass
    body (the bypass refreshed the entry). (c) N unique bypassed URLs:
    bypasses +N, origin +N, entries grow by exactly N more (one per distinct
    key), not by 2N or the request count.

    NEGATIVE CONTROL: dropping the cache_turbo_bypass line (nothing bypasses)
    or swapping it for cache_turbo_bypass_uri (bypass never stores) goes red --
    see the PR body for the observed runs."""
    ep = "/_cache_bypstore"
    n = 40
    tag = f"{time.time():.6f}"
    by0 = _admin_stat(ng, "bypasses", ep)
    ent0 = _admin_stat(ng, "entries", ep)
    base = origin.hits_for(f"/bs-{tag}")

    same = f"/bypstore/bs-{tag}-same"
    last = b""
    for i in range(n):
        s, last, h = fetch(ng.port, same + "?nocache=1")
        assert s == 200 and h.get("x-ct-status") == "BYPASS", \
            f"same-URL bypass {i}: {s} {h.get('x-ct-status')}"
    assert _admin_stat(ng, "bypasses", ep) - by0 == n, \
        f"bypasses delta {_admin_stat(ng, 'bypasses', ep) - by0} != {n}"
    assert origin.hits_for(f"/bs-{tag}-same") == n and \
        origin.hits_for(f"/bs-{tag}") - base == n, \
        f"origin delta {origin.hits_for(f'/bs-{tag}') - base} != {n}"
    # the store may land after the response is read: wait on the counter
    assert wait_for(lambda: _admin_stat(ng, "entries", ep) - ent0 == 1), \
        (f"one distinct key must hold exactly one entry, got delta "
         f"{_admin_stat(ng, 'entries', ep) - ent0}")

    # (b) the bypass refreshed the entry: plain read is a HIT with that body
    s, body, h = fetch(ng.port, same)
    assert s == 200 and h.get("x-ct-status") == "HIT", \
        f"plain read after bypass flood: {s} {h.get('x-ct-status')}"
    assert body == last, "bypass did not refresh the cached body"
    assert origin.hits_for(f"/bs-{tag}") - base == n, \
        "the plain HIT reached the origin"

    # (c) N unique bypassed URLs: origin +N, entries bounded by distinct keys
    for i in range(n):
        s, _, h = fetch(ng.port, f"/bypstore/bs-{tag}-u{i}?nocache=1")
        assert s == 200 and h.get("x-ct-status") == "BYPASS", \
            f"unique bypass {i}: {s} {h.get('x-ct-status')}"
    assert _admin_stat(ng, "bypasses", ep) - by0 == 2 * n, \
        f"bypasses delta {_admin_stat(ng, 'bypasses', ep) - by0} != {2 * n}"
    assert origin.hits_for(f"/bs-{tag}") - base == 2 * n, \
        f"origin delta {origin.hits_for(f'/bs-{tag}') - base} != {2 * n}"
    distinct = 1 + n
    assert wait_for(lambda: _admin_stat(ng, "entries", ep) - ent0 == distinct), \
        (f"entries delta {_admin_stat(ng, 'entries', ep) - ent0} != "
         f"{distinct} distinct keys")
    assert 1 <= _admin_stat(ng, "entries", ep) - ent0 <= distinct, \
        "zone growth exceeded the number of distinct keys"


def test_key_cookie(ng: Nginx) -> None:
    """v15: cache_turbo_key_cookie value-keys a cookie into the cache key for a
    DIY user, the same tier-3 engine the magento preset uses. Different values
    are different entries; the same value shares one; an absent cookie is its
    own anonymous bucket. EXACT-name match and all-Cookie-headers scan are the
    same anti-bucket-selection guarantees the preset carries."""
    seg_a = {"Cookie": "seg=aaaa1111bbbb2222"}
    _, ba1, _ = fetch(ng.port, "/kc/page", headers=seg_a)
    _, ba2, ha2 = fetch(ng.port, "/kc/page", headers=seg_a)
    assert ha2.get("x-ct-status") == "HIT" and ba1 == ba2, \
        "same seg value must key to its own entry and HIT"

    # a DIFFERENT value must not see A's body -- the value is in the KEY
    seg_b = {"Cookie": "seg=cccc3333dddd4444"}
    _, bb1, _ = fetch(ng.port, "/kc/page", headers=seg_b)
    assert bb1 != ba1, \
        "a different seg value was served another segment's body -- cross-user leak"

    # OVER-LONG values (> 256 bytes) collapse to ONE bucket, marked by the
    # reserved 0xffffffff length field and no value bytes. Two DIFFERENT
    # over-long values must therefore share an entry -- that is the cap doing
    # its job. The only requests in that bucket are other over-long ones.
    big_x = {"Cookie": "seg=" + ("x" * 300)}
    big_y = {"Cookie": "seg=" + ("y" * 400)}
    _, bx1, _ = fetch(ng.port, "/kc/page", headers=big_x)
    _, by1, hy1 = fetch(ng.port, "/kc/page", headers=big_y)
    assert hy1.get("x-ct-status") == "HIT" and by1 == bx1, \
        ("two distinct over-long key-cookie values must collapse to ONE bucket "
         f"-- otherwise the cap does not bound anything, got {hy1.get('x-ct-status')}")

    # ...but that bucket must be DISTINCT from the anonymous (absent-cookie)
    # one, or an over-long value poisons the entry every cookie-less visitor
    # reads. This is the assertion that fails if the cap is implemented by
    # simply dropping the fold.
    _, banon, _ = fetch(ng.port, "/kc/page")
    assert banon != bx1, \
        ("an over-long value must NOT land in the anonymous bucket -- dropping "
         "the fold instead of marking it poisons every cookie-less visitor")

    # ...and distinct from an in-range value's bucket.
    assert bx1 != ba1 and bx1 != bb1, \
        "the oversize bucket must not collide with an in-range segment's entry"

    # A value at exactly the cap is still folded VERBATIM -- the boundary is
    # inclusive, so a legitimate 256-byte fingerprint keeps its own entry.
    at_cap = {"Cookie": "seg=" + ("z" * 256)}
    _, bz1, _ = fetch(ng.port, "/kc/page", headers=at_cap)
    assert bz1 != bx1, \
        ("a value of exactly 256 bytes is at the cap, not over it -- it must "
         "still key to its own entry, not the oversize bucket")
    _, bb2, hb2 = fetch(ng.port, "/kc/page", headers=seg_b)
    assert hb2.get("x-ct-status") == "HIT" and bb2 == bb1, \
        "each seg value must warm and HIT its own entry"

    # the cookie-less anonymous entry is a third, separate bucket
    _, ban, _ = fetch(ng.port, "/kc/page")
    _, ban2, han2 = fetch(ng.port, "/kc/page")
    assert han2.get("x-ct-status") == "HIT" and ban2 == ban, "anonymous entry caches"
    assert ban != ba1 and ban != bb1, "anonymous is its own bucket, not a segment's"

    # EXACT-name: a cookie whose name merely ends with "seg" is a different
    # cookie and must not select seg's bucket.
    _, bd, _ = fetch(ng.port, "/kc/decoy",
                     headers={"Cookie": "notseg=aaaa1111bbbb2222"})
    _, bda, _ = fetch(ng.port, "/kc/decoy")
    assert bd == bda, \
        "notseg must not be read as seg -- exact-name keeps the bucket out of client hands"

    # ALL Cookie headers scanned: the real cookie hidden in a SECOND header must
    # key identically to the same cookie in one header (else attacker-chosen).
    _, bs, _ = fetch_dup(ng.port, "/kc/split",
                         [("Cookie", "other=x"),
                          ("Cookie", "seg=eeee5555ffff6666")])
    _, bs2, hs2 = fetch(ng.port, "/kc/split",
                        headers={"Cookie": "other=x; seg=eeee5555ffff6666"})
    assert hs2.get("x-ct-status") == "HIT" and bs2 == bs, \
        "a seg cookie in a second Cookie header must key identically"


def test_require_header(ng: Nginx) -> None:
    """PR-A: cache_turbo_require_header inverts the store default on a location
    from "cacheable unless vetoed" to "uncacheable unless the origin affirms
    it". Only the application can decide for an origin like GraphQL, which
    answers queries and mutations on the same URI+method and returns errors as
    HTTP 200. Every assert is on a POSITIVE X-CT-Status: each refusal case is a
    plain MISS, and a MISS carries no x-cache, so an absence assert here would
    pass even if the gate never ran."""
    # affirmative -> stored and served. "yes"/"1"/"on" each on their own URI so
    # one value's entry can never satisfy another's assert.
    for i, val in enumerate(("yes", "1", "on", "YES", "On")):
        p = f"/gql/ok{i}"
        _, b1, h1 = fetch(ng.port, p, headers={"X-Want-Cacheable": val})
        assert h1.get("x-ct-status") == "MISS", \
            f"cold fetch of {p} should be MISS, got {h1.get('x-ct-status')}"
        _, b2, h2 = fetch(ng.port, p, headers={"X-Want-Cacheable": val})
        assert h2.get("x-ct-status") == "HIT" and b2 == b1, \
            f"{val!r} is affirmative -> must store and HIT, got {h2.get('x-ct-status')}"
        # STRIPPED before store, asserted per value rather than once after the
        # loop: this cache is the header's intended consumer, and a HIT must not
        # replay the origin's internal store signal downstream. Checked inside
        # the loop so every affirmative proves its own strip -- a single assert
        # after the loop would silently only ever test the last value.
        assert "x-graphql-cacheable" not in {k.lower() for k in h2}, \
            f"{val!r}: the store opt-in header must be stripped, not replayed"

    # every non-affirmative value refuses the store -> the second fetch is a
    # fresh origin body, never a HIT. "note"/"1x"/"onward" specifically catch a
    # prefix compare that would read them as affirmative.
    # No "" case here: nginx drops an empty-valued response header in the proxy
    # layer, so it never reaches the gate at all -- an "" row would silently be
    # a second copy of the /gql/absent case below, not an empty-value test. The
    # gate's own len-based checks still refuse an empty value if one ever does
    # arrive (a non-proxy content phase, say); it just isn't reachable here.
    for i, val in enumerate(("no", "0", "note", "1x", "onward", "yes-but")):
        p = f"/gql/no{i}"
        _, b1, _ = fetch(ng.port, p, headers={"X-Want-Cacheable": val})
        _, b2, h2 = fetch(ng.port, p, headers={"X-Want-Cacheable": val})
        assert h2.get("x-ct-status") == "MISS" and b2 != b1, \
            f"{val!r} is not affirmative -> must never store, got {h2.get('x-ct-status')}"

    # Pins WHY there is no "" row above, on the ungated control location so the
    # proxy layer's own behaviour is what's observed: nginx does not forward an
    # empty-valued response header (the origin demonstrably sends
    # "X-GraphQL-Cacheable: "). If a future nginx starts forwarding it, this
    # fails and the "" case becomes worth testing on the gate directly.
    _, _, he = fetch(ng.port, "/nogql/empty", headers={"X-Want-Cacheable": ""})
    assert he.get("X-GraphQL-Cacheable") is None, (
        "nginx now forwards an empty-valued header -- add an empty-value case "
        "to the refusal loop above, it is no longer just /gql/absent")

    # header ABSENT entirely -> refuse (the fail-closed default of the gate)
    _, ba1, _ = fetch(ng.port, "/gql/absent")
    _, ba2, ha2 = fetch(ng.port, "/gql/absent")
    assert ha2.get("x-ct-status") == "MISS" and ba2 != ba1, \
        "no opt-in header at all must refuse the store"

    # The configured opt-in header can legally be named "Expires". The response
    # policy walker must still evaluate it as a require_header candidate even
    # though Expires is also a TTL-bearing response header.
    _, be1, he1 = fetch(ng.port, "/reqexp/ok",
                        headers={"X-Want-Expires": "yes"})
    assert he1.get("x-ct-status") == "MISS", \
        f"cold Expires opt-in should be MISS, got {he1.get('x-ct-status')}"
    _, be2, he2 = fetch(ng.port, "/reqexp/ok",
                        headers={"X-Want-Expires": "yes"})
    assert he2.get("x-ct-status") == "HIT" and be2 == be1, \
        "Expires used as cache_turbo_require_header must still permit storage"

    # DUPLICATED + conflicting ("yes" and "no") -> ambiguous -> refuse, in BOTH
    # orders: the gate scans the whole headers_out list, so a first-match-wins
    # implementation would store the yes-first case and leak an uncacheable body.
    for order in ("yes|no", "no|yes"):
        p = f"/gql/dup{order.split('|')[0]}"
        _, bd1, _ = fetch(ng.port, p, headers={"X-Want-Cacheable": order})
        _, bd2, hd2 = fetch(ng.port, p, headers={"X-Want-Cacheable": order})
        assert hd2.get("x-ct-status") == "MISS" and bd2 != bd1, \
            f"conflicting duplicate opt-in ({order}) is ambiguous -> must refuse"

    # UNSET on a location => gate inert => the module's normal path is untouched.
    # Without this, a gate that refused everything everywhere would still pass
    # every refusal assert above.
    _, bn1, _ = fetch(ng.port, "/nogql/page")
    _, bn2, hn2 = fetch(ng.port, "/nogql/page")
    assert hn2.get("x-ct-status") == "HIT" and bn2 == bn1, \
        "an unset require_header must leave normal caching alone"


def test_status_variable(ng: Nginx) -> None:
    """$cache_turbo_status (echoed as X-CT-Status): MISS on the cold fetch,
    HIT on the second, BYPASS when a cache_turbo_bypass predicate trips. Also
    confirms the bypass bumped the cache_turbo_bypasses_total counter."""
    import re
    _, _, h0 = fetch(ng.port, "/ctstatus/s")
    assert h0.get("x-ct-status") == "MISS", \
        f"cold fetch should be MISS, got {h0.get('x-ct-status')}"
    _, _, h1 = fetch(ng.port, "/ctstatus/s")
    assert h1.get("x-ct-status") == "HIT", \
        f"second fetch should be HIT, got {h1.get('x-ct-status')}"

    _, b, _ = fetch(ng.port, "/_cache?format=prometheus")
    m = re.search(r'cache_turbo_bypasses_total\{zone="main"\} (\d+)', b)
    assert m, f"no bypasses_total sample:\n{b[:300]}"
    before = int(m.group(1))

    _, _, h2 = fetch(ng.port, "/ctstatus/s?nocache=1")
    assert h2.get("x-ct-status") == "BYPASS", \
        f"bypass fetch should be BYPASS, got {h2.get('x-ct-status')}"

    _, b2, _ = fetch(ng.port, "/_cache?format=prometheus")
    after = int(re.search(r'cache_turbo_bypasses_total\{zone="main"\} (\d+)',
                          b2).group(1))
    assert after == before + 1, \
        f"bypasses_total should increment on a bypass: {before} -> {after}"


def test_dynamic_response_header_not_cached(ng: Nginx) -> None:
    """AUD30-DYNAMIC-HEADER-DUPLICATION: a downstream add_header using
    $cache_turbo_status is evaluated once per response, not stored at MISS time
    and replayed beside the live HIT value. Inspect http.client's raw header
    pairs: the ordinary dict helpers collapse duplicates and masked this bug.

    X-Cache-Turbo is the spelling recommended by the public docs; X-CT-Status
    is retained as the original reproducer. X-Backend is an upstream-header
    fidelity control, and X-Cache is the module's locally generated HIT header.
    """
    path = "/ctstatus/aud30-r2-dup"

    def raw_headers() -> list[tuple[str, str]]:
        conn = http.client.HTTPConnection("127.0.0.1", ng.port,
                                          timeout=HTTP_TIMEOUT)
        try:
            conn.request("GET", path, headers={"Connection": "close"})
            resp = conn.getresponse()
            assert resp.status == 200, f"unexpected status {resp.status}"
            resp.read()
            return [(k.lower(), v) for k, v in resp.getheaders()]
        finally:
            conn.close()

    miss = raw_headers()
    hit = raw_headers()

    def values(headers: list[tuple[str, str]], name: str) -> list[str]:
        return [v for k, v in headers if k == name]

    assert values(miss, "x-cache-turbo") == ["MISS"], \
        f"MISS must carry one live X-Cache-Turbo value: {miss!r}"
    assert values(hit, "x-cache-turbo") == ["HIT"], \
        f"HIT replayed a stored MISS beside its live value: {hit!r}"
    assert values(miss, "x-ct-status") == ["MISS"], \
        f"MISS must carry one live X-CT-Status value: {miss!r}"
    assert values(hit, "x-ct-status") == ["HIT"], \
        f"HIT replayed the original X-CT-Status reproducer: {hit!r}"
    assert values(miss, "x-backend") == ["origin-42"], \
        f"MISS lost or duplicated the upstream header: {miss!r}"
    assert values(hit, "x-backend") == ["origin-42"], \
        f"HIT lost or duplicated the cached upstream header: {hit!r}"
    assert values(miss, "x-cache") == [], \
        f"MISS unexpectedly carried a module cache-hit header: {miss!r}"
    assert values(hit, "x-cache") == ["HIT"], \
        f"HIT must carry exactly one module-generated X-Cache: {hit!r}"


def test_status_stale(ng: Nginx, origin: Origin) -> None:
    """$cache_turbo_status = STALE while serving a stale copy. /ctstale/ has
    beta 1 so the refresh dice ~never fires (the read stays a clean STALE serve
    rather than flipping to a fresh HIT). Locks the ST_STALE arm of the var."""
    fetch(ng.port, "/ctstale/s")                  # prime: MISS, fresh 1s
    time.sleep(1.3)                               # past fresh, within the 4s stale
    _, _, h = fetch(ng.port, "/ctstale/s")
    assert h.get("x-ct-status") == "STALE", \
        f"stale serve should report STALE, got {h.get('x-ct-status')}"
    drain_origin(origin)       # settle any async bg refresh before the next test


def test_status_expired(ng: Nginx, origin: Origin) -> None:
    """$cache_turbo_status = EXPIRED when a cached entry is found past its whole
    serveable window and refetched from origin — distinct from a cold MISS
    (which test_status_variable covers). Locks the ST_EXPIRED arm + the
    nginx-aligned semantics (EXPIRED != only-if-cached-504). Runs on /ctexp/
    (fresh 1s, stale_mult 2: whole window 2s) so the wait is window + 0.3."""
    fetch(ng.port, "/ctexp/e")                  # prime: MISS, fresh 1s, stale to 2s
    time.sleep(2.3)                               # past the entire 2s window (TTL+0.3)
    _, _, h = fetch(ng.port, "/ctexp/e")
    assert h.get("x-ct-status") == "EXPIRED", \
        f"expired-refetch should report EXPIRED, got {h.get('x-ct-status')}"
    drain_origin(origin)


def test_serve_reason_variable(ng: Nginx, origin: Origin) -> None:
    """S7.2: $cache_turbo_serve_reason (echoed as X-CT-Reason) is the UNFOLDED
    per-request serve outcome. Drives all five values on the private sr72z
    zone, kept separate from s71z/brkiz/etc. so this test's own breaker
    priming (expects CLOSED, then trips it itself) is not polluted by another
    test's already-tripped breaker.

    FRESH  : /sr72/ second fetch, within the 2s fresh window.
    STALE  : /sr72/ third fetch, past fresh (2s) but within the x4=8s stale
             window (beta 1 keeps the refresh dice from firing, same
             discipline as test_status_stale).
    STALE-IF-ERROR : /sr72sie/ fully expired (past the stale_mult-1 1s stale window) with
             the origin down; the "sieserve" request-suffix marker armed a
             serve-on-error snapshot on priming (same convention as
             test_sie_serve_on_error).
    STALE-BREAKER  : /sr72brk/dead, primed then origin killed. threshold=1
             means the FIRST dead-origin request trips CLOSED->OPEN and still
             surfaces the raw origin error (not a serve at all, so it does
             NOT report STALE-BREAKER); the SECOND request finds the breaker
             OPEN and is served the armed fallback -- that is the one this
             test asserts on (same two-fetch shape as test_breaker_counters).
    BREAKER-503    : /sr72brk/never -- NEVER primed, so once the breaker above
             is OPEN this key has no snapshot of any age and falls into
             ngx_http_cache_turbo_breaker_unavailable(), the local 503 that
             never touches the origin.
    """
    # FRESH. Use a new cache key on each attempt: a slow prime can consume the
    # freshness guard before its response reaches this process, so retrying the
    # same key would only observe the already-aged entry.
    fresh_uri = ""
    elapsed = 0.0
    h_fresh: dict[str, str] = {}
    for attempt in range(3):
        fresh_uri = f"/sr72/fresh-{time.time_ns()}-{attempt}"
        t_prime = time.monotonic()
        fetch(ng.port, fresh_uri)                 # prime: MISS, stores
        _, _, h_fresh = fetch(ng.port, fresh_uri)
        elapsed = time.monotonic() - t_prime
        if elapsed < 1.0:
            break
    else:
        raise AssertionError(
            "TIMING PRECONDITION violated: box exceeded the 1s prime-and-"
            f"read-back budget on all 3 fresh keys; last elapsed={elapsed:.3f}s. "
            "This is an environment speed problem, not a module-behaviour "
            "failure; do not read it as evidence $cache_turbo_serve_reason "
            "mis-reports FRESH."
        )
    # TTL-FRESH-RACE (2026-08-24 and 2026-11-10, asan-soak): the native cache
    # clock stores integer-second deadlines. With a 1s TTL, an immediate read
    # that crosses the next integer-second boundary is legitimately STALE even
    # when the measured request elapsed time is well below 1s. The dedicated
    # 2s fixture window leaves one whole clock tick of guard while the strict
    # prime-to-read elapsed < 1s still proves the read must be FRESH. Starting
    # before the prime matters: cache storage precedes completion of the prime
    # response, so a clock started afterwards can omit already-consumed TTL.
    # This arm
    # cannot be fixed by sleeping longer (it needs to be EARLY, not late), so
    # the elapsed time remains an explicit timing precondition. It is NOT
    # scaled through sanitizer_time_scale(): that helper stretches test waits,
    # while this budget is the real wall-clock deadline enforced by the server.
    assert h_fresh.get("x-ct-reason") == "FRESH", \
        f"fresh serve should report FRESH, got {h_fresh.get('x-ct-reason')}"

    # STALE
    time.sleep(2.3)                                # past fresh, within 8s stale
    _, _, h_stale = fetch(ng.port, fresh_uri)
    assert h_stale.get("x-ct-reason") == "STALE", \
        f"stale serve should report STALE, got {h_stale.get('x-ct-reason')}"
    drain_origin(origin)

    # STALE-IF-ERROR
    s0, b0, _ = fetch(ng.port, "/sr72sie/sieserve-k1")   # arms sie window
    assert s0 == 200 and b0, f"sie prime failed: {s0} {b0!r}"
    time.sleep(1.3)                                # past fresh (1s), stale_mult 1 -> 1s window
    origin.fail = True
    try:
        s_sie, b_sie, h_sie = fetch(ng.port, "/sr72sie/sieserve-k1")
        assert s_sie == 200 and b_sie == b0, \
            f"SIE serve-on-error returned {s_sie} {b_sie!r}, expected stale 200 {b0!r}"
        assert h_sie.get("x-ct-reason") == "STALE-IF-ERROR", \
            (f"SIE serve should report STALE-IF-ERROR, got "
             f"{h_sie.get('x-ct-reason')}")
    finally:
        origin.fail = False
        drain_origin(origin)

    # STALE-BREAKER + BREAKER-503
    s_prime, b_prime, _ = fetch(ng.port, "/sr72brk/dead")
    assert s_prime == 200 and b_prime, f"breaker prime failed: {s_prime} {b_prime!r}"

    time.sleep(1.3)   # past fresh (1s), stale_mult 1 -> 1s window: L1-expired
    origin.fail = True
    try:
        s_trip, _, _ = fetch(ng.port, "/sr72brk/dead")
        assert s_trip != 200, \
            (f"tripping request was answered 200 -- expected it to reach "
             f"the dead origin and fail, got {s_trip}")

        s_brk, _, h_brk = fetch(ng.port, "/sr72brk/dead")
        assert s_brk == 200, \
            f"breaker OPEN did not fall back to the any-age snapshot, got {s_brk}"
        assert h_brk.get("x-ct-reason") == "STALE-BREAKER", \
            (f"breaker fallback serve should report STALE-BREAKER, got "
             f"{h_brk.get('x-ct-reason')}")

        s_503, _, h_503 = fetch(ng.port, "/sr72brk/never")
        assert s_503 == 503, \
            f"breaker OPEN + no cached copy should 503, got {s_503}"
        assert h_503.get("x-ct-reason") == "BREAKER-503", \
            (f"breaker refusal should report BREAKER-503, got "
             f"{h_503.get('x-ct-reason')}")
    finally:
        origin.fail = False
        drain_origin(origin)


def _heq_credentialed_leaks(ng: Nginx, path: str, primed: bytes,
                            live: bool) -> list:
    """Send every HEQ_CREDENTIALED shape to `path` and return the leaks: an
    X-Cache header, the primed body, or a status that disagrees with `live`
    (True: the origin is healthy and must answer 200; False: the origin is
    failing, so a 200 can only come from a stored copy)."""
    out = []
    for label, hdr in HEQ_CREDENTIALED:
        s, b, h = fetch(ng.port, path, headers=hdr)
        if h.get("x-cache") is not None or (s == 200) != live or b == primed:
            out.append((path, label, s, h.get("x-cache"), b == primed))
    return out


def test_stale_windows_veto_credentialed_requests(
        ng: Nginx, origin: Origin) -> None:
    """HG-EQUIV-STALE-AUTH: inside a stale-if-error window (/heqsie/, the
    response's own stale-if-error=30), a keep_stale window (/heqks/,
    keep_stale 1h) and an SWR window (/heqswr/), a request carrying
    Authorization or the location's session cookie is never served the
    stored copy and its own response is never stored; an anonymous request
    still gets STALE-IF-ERROR / STALE (the controls).

    Every entry carries the `ccpublic` marker so the RFC 9111 SS3.5
    BLOBF_AUTH_SHAREABLE serve gate admits it: the request-side veto (the
    Authorization lookup gate and the cookie bypass predicate) is then the
    only refusal left. Credentialed outcomes are collected and asserted
    together, so a negative control shows every window that leaked. The
    SIE/keep_stale arms run first, against a failing origin that stores
    nothing; the SWR arm runs last because a leaked STALE serve there fires
    a background refresh that rewrites the entry.

    No store under credentials: the SWR arm's credentialed requests reach a
    healthy origin that answers `public`. Had either response been stored,
    the anonymous control would read it as a fresh HIT instead of the
    primed copy as STALE."""
    swr = "/heqswr/ccpublic-heqswr-veto"
    sie = "/heqsie/ccpublic-sieserve-heqsie-veto"
    keep = "/heqks/ccpublic-heqks-veto"
    primed = {}

    def prime(p: str) -> None:
        s, b, h = fetch(ng.port, p)
        assert s == 200 and b and "x-cache" not in h, \
            f"prime {p} failed: {s} {b!r} {h.get('x-cache')!r}"
        primed[p] = b

    for p in (sie, keep):
        prime(p)
    # Past fresh (1s) and stale_mult 1, so only the stale-if-error /
    # keep_stale window can serve.
    time.sleep(1.3)
    leaks = []
    origin.fail = True
    try:
        for p in (sie, keep):
            leaks += _heq_credentialed_leaks(ng, p, primed[p], live=False)
            s, b, h = fetch(ng.port, p)
            assert s == 200 and b == primed[p], \
                (f"anonymous control {p}: dead origin was not covered by the "
                 f"fallback window, got {s} {b!r}; leaks={leaks}")
            assert h.get("x-cache") == "STALE-IF-ERROR", \
                (f"anonymous control {p} served X-Cache={h.get('x-cache')!r}, "
                 f"expected STALE-IF-ERROR; leaks={leaks}")
    finally:
        origin.fail = False
        drain_origin(origin)

    # /heqswr/ is primed only now, so the outage arms above cannot age it out
    # of its stale window (stale_mult 8): past fresh, inside the window.
    prime(swr)
    time.sleep(1.3)
    try:
        leaks += _heq_credentialed_leaks(ng, swr, primed[swr], live=True)
        s, b, h = fetch(ng.port, swr)
        assert s == 200 and b == primed[swr], \
            (f"anonymous control {swr}: expected the primed copy, got {s} "
             f"{b!r} -- a credentialed response was stored; leaks={leaks}")
        assert h.get("x-cache") == "STALE", \
            (f"anonymous control {swr} served X-Cache={h.get('x-cache')!r}, "
             f"expected STALE; leaks={leaks}")
    finally:
        drain_origin(origin)

    assert not leaks, \
        ("a credentialed request was served from, or stored into, a stale "
         f"window (path, credential, status, X-Cache, primed body): {leaks}")


# HG-DECEPT-SUFFIX: credential kind -> (request header, principal the origin
# echoes into the private body). "a" = Authorization (request-side veto in
# access_eligible); "c" = the `decsess` cookie, covered only by the README
# cache_turbo_bypass + cache_turbo_no_store pair on $cookie_decsess.
DECEPT_VICTIM = {
    "a": ({"Authorization": "Bearer VICTIMTOKEN"}, "Bearer VICTIMTOKEN"),
    "c": ({"Cookie": "decsess=VICTIMSESS"}, "VICTIMSESS"),
}
# Origin response-header markers carried in the mount name. Only the plain and
# public variants leave an anonymous response storable; setcookie and private
# are refused by the RFC 9111 store floor whoever asks.
DECEPT_VARIANTS = ("setcookie", "ccprivate", "ccpublic", "plain")
DECEPT_ANON_STORABLE = ("ccpublic", "plain")


def _decept_digest(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()


def _decept_check_victim(label: str, variant: str, victim_body: str,
                         got: tuple) -> None:
    """The credentialed request must reach the origin and get its own body
    with the origin's privacy headers intact and nothing from the cache."""
    s, b, h = got
    assert s == 200 and b == victim_body, (label, s, b)
    assert h.get("x-cache") is None and h.get("x-ct-status") != "HIT", (
        label, "credentialed request was served from the cache", h)
    if variant == "ccprivate":
        assert "private" in h.get("cache-control", ""), (label, h)
    if variant == "setcookie":
        assert "sess=abc" in h.get("set-cookie", ""), (label, h)


def _decept_check_attacker(label: str, victim_digest: str, got: tuple) -> str:
    """An anonymous request never receives the victim body, never carries the
    victim's headers out of the cache, and is never served as a credentialed
    response. Returns the body digest for later comparison."""
    s, b, _h = got
    assert s == 200, (label, s)
    assert "VICTIM-PRIVATE-PROFILE" not in b and \
        _decept_digest(b) != victim_digest, (
            label, "attacker received the victim's private body", b)
    return _decept_digest(b)


def _decept_run(ng: Nginx, origin: Origin, kind: str, variant: str,
                seq: str) -> None:
    """One variant, one sequence. seq "a": victim then attacker; "b": attacker
    then victim. Both end with a second attacker read: a HIT of the anonymous
    body where that is storable (proves the cache is live, so the assertions
    above are not vacuous), else another origin read."""
    hdr, principal = DECEPT_VICTIM[kind]
    victim_body = f"VICTIM-PRIVATE-PROFILE principal={principal}\n"
    vdig = _decept_digest(victim_body)
    path = f"/decept-{kind}-{variant}/account/profile/x.css?seq={seq}"
    label = f"{kind}/{variant}/{seq}"
    base = origin.hits_for(path)

    def victim():
        got = fetch(ng.port, path, headers=hdr)
        _decept_check_victim(label + "/victim", variant, victim_body, got)

    def attacker(step: str) -> tuple:
        got = fetch(ng.port, path)
        return got, _decept_check_attacker(f"{label}/{step}", vdig, got)

    if seq == "a":
        victim()
        (_, _, h1), d1 = attacker("attacker1")
    else:
        (_, _, h1), d1 = attacker("attacker1")
        victim()
    assert h1.get("x-cache") is None, (label, "cold anonymous read hit", h1)
    (_, _, h2), d2 = attacker("attacker2")
    storable = variant in DECEPT_ANON_STORABLE
    if storable:
        assert h2.get("x-cache") == "HIT" and h2.get("x-ct-status") == "HIT", (
            label, "anonymous body should be cached and served", h2)
        assert "set-cookie" not in h2, (label, h2)
        if seq == "b":
            assert d2 == d1, (label, "victim read replaced the anonymous entry")
    else:
        assert h2.get("x-cache") is None, (label, h2)
    expected = 2 if storable else 3
    assert origin.hits_for(path) - base == expected, (
        label, expected, origin.hits_for(path) - base)


def test_web_cache_deception_suffix(ng: Nginx, origin: Origin) -> None:
    """HG-DECEPT-SUFFIX: a private dynamic route whose URL ends in a static
    extension (/account/profile/x.css) is never cross-served. For an
    Authorization header and for a session cookie (README bypass + no_store
    pair), each with a response carrying Set-Cookie, `Cache-Control: private`,
    `Cache-Control: public` and no cache headers: sequence A (victim then
    attacker) and sequence B (attacker then victim) must never hand either
    principal the other's body. Control: a public static .css route still
    HITs, so the refusals are not a module that caches nothing."""
    for kind in ("a", "c"):
        for variant in DECEPT_VARIANTS:
            for seq in ("a", "b"):
                _decept_run(ng, origin, kind, variant, seq)

    p = "/decept-ctl/static/site.css"
    base = origin.hits_for(p)
    s1, b1, h1 = fetch(ng.port, p)
    s2, b2, h2 = fetch(ng.port, p)
    assert s1 == s2 == 200 and b1 == b2, (s1, s2, b1, b2)
    assert h1.get("x-ct-status") == "MISS", h1
    assert h2.get("x-cache") == "HIT" and h2.get("x-ct-status") == "HIT", h2
    assert origin.hits_for(p) - base == 1, origin.hits_for(p) - base


# HG-FWD-HOST-PROTO: the origin reflects X-Forwarded-Host, X-Forwarded-Proto
# and Forwarded into the body, a Location and a Link header and answers a
# cacheable 200. The location carries the README trusted-hop template.
FWD_EVIL = {
    "X-Forwarded-Host": "evil-fwd.example",
    "X-Forwarded-Proto": "evilproto",
    "Forwarded": "for=6.6.6.6;host=evil-fwd.example;proto=evilproto",
}
FWD_MARKERS = ("evil-fwd.example", "evilproto", "6.6.6.6")


def _fwd_assert_clean(label: str, got: tuple) -> str:
    """No attacker value in the body, Location or Link; the origin saw the
    values nginx established ($host, $scheme) and no Forwarded header."""
    s, b, h = got
    assert s == 200, (label, s)
    surfaces = (b, h.get("location", ""), h.get("link", ""))
    for marker in FWD_MARKERS:
        assert not any(marker in x for x in surfaces), (
            label, "attacker forwarding value reached the response", marker,
            surfaces)
    assert "host=127.0.0.1 proto=http forwarded=- " in b, (label, b)
    assert h.get("location") == "http://127.0.0.1/next", (label, h)
    return b


def test_forwarded_host_proto_never_cross_served(ng: Nginx,
                                                 origin: Origin) -> None:
    """HG-FWD-HOST-PROTO: with the README trusted-hop template, an attacker's
    X-Forwarded-Host / X-Forwarded-Proto / Forwarded values never reach the
    origin, so they never land in a cached body, Location or Link a victim
    receives. Victim-first and attacker-first, each: MISS then HIT, one origin
    contact, identical bodies."""
    for seq in ("attacker-first", "victim-first"):
        path = f"/fwd-hp/page-{seq}"
        base = origin.hits_for(path)
        first_hdr = {} if seq == "victim-first" else FWD_EVIL
        second_hdr = FWD_EVIL if seq == "victim-first" else {}
        g1 = fetch(ng.port, path, headers=first_hdr)
        g2 = fetch(ng.port, path, headers=second_hdr)
        b1 = _fwd_assert_clean(f"{seq}/first", g1)
        b2 = _fwd_assert_clean(f"{seq}/second", g2)
        assert b1 == b2, (seq, "bodies differ", b1, b2)
        assert g1[2].get("x-ct-status") == "MISS", (seq, g1[2])
        assert g2[2].get("x-ct-status") == "HIT", (seq, g2[2])
        assert origin.hits_for(path) - base == 1, (
            seq, origin.hits_for(path) - base)


# HG-FWD-ORIGINAL-TARGET: the origin routes on X-Original-URL / X-Rewrite-URL.
def test_original_target_headers_never_cross_served(ng: Nginx,
                                                    origin: Origin) -> None:
    """HG-FWD-ORIGINAL-TARGET: with the README trusted-hop template an
    attacker's X-Original-URL / X-Rewrite-URL (naming /fwd-ot/admin) never
    reaches the origin, so the cached /fwd-ot/page is the public page for
    every requester. Both headers, both orders; MISS then HIT, one origin
    contact per path."""
    attack = {"X-Original-URL": "/fwd-ot/admin/panel",
              "X-Rewrite-URL": "/fwd-ot/admin/panel"}
    for hname, hval in attack.items():
        for seq in ("victim-first", "attacker-first"):
            path = f"/fwd-ot/page-{hname.lower()}-{seq}"
            label = f"{hname}/{seq}"
            base = origin.hits_for(path)
            evil = {hname: hval}
            first_hdr = {} if seq == "victim-first" else evil
            second_hdr = evil if seq == "victim-first" else {}
            g1 = fetch(ng.port, path, headers=first_hdr)
            g2 = fetch(ng.port, path, headers=second_hdr)
            for step, g in (("first", g1), ("second", g2)):
                assert g[0] == 200 and g[1] == "PUBLIC-PAGE\n", (
                    label, step, "attacker-routed body served", g[0], g[1])
            assert g1[2].get("x-ct-status") == "MISS", (label, g1[2])
            assert g2[2].get("x-ct-status") == "HIT", (label, g2[2])
            assert origin.hits_for(path) - base == 1, (
                label, origin.hits_for(path) - base)
    # Control: the fixture really routes on the header (a direct hit on the
    # origin with the header gets the admin body), so the oracle can go red.
    for hname, hval in attack.items():
        s, b, _h = fetch(origin.port, "/fwd-ot/direct", headers={hname: hval})
        assert s == 200 and b == "ADMIN-SECRET-PANEL\n", (hname, s, b)


# HG-STATUS-ERR-DEFAULT: with the default status policy (a 200 TTL and no
# status-code line) an error is never stored. The origin answers /sxdef/<code>
# with exactly <code>; /sxpos/ opts into `cache_turbo_valid 404 1m`.
SX_ERROR_CODES = (400, 401, 403, 404, 405, 410, 421, 429, 500, 503)


def _sx_assert_not_stored(prefix: str, ng: Nginx, origin: Origin,
                          code: int) -> None:
    path = f"{prefix}{code}"
    base = origin.hits_for(path)
    got = [fetch_raw(ng.port, path) for _ in range(2)]
    for i, (status, body, hdr) in enumerate(got):
        assert status == code, (code, i, status)
        assert body.startswith(f"sx-{code}-"), (code, i, body)
        assert hdr.get("x-ct-status") != "HIT" and \
            hdr.get("x-cache") != "HIT", (code, i, hdr)
    assert got[0][1] != got[1][1], (code, "second body is a replay", got)
    assert origin.hits_for(path) - base == 2, (
        code, "origin not contacted twice", origin.hits_for(path) - base)


def test_default_status_policy_never_stores_errors(ng: Nginx,
                                                   origin: Origin) -> None:
    """HG-STATUS-ERR-DEFAULT: on a location with the default status policy an
    origin 400/401/403/404/405/410/421/429/500/503 is never stored: two GETs of
    one URL both reach the origin and neither is a HIT. Positive control: a
    location with `cache_turbo_valid 404 1m` stores the same 404."""
    for code in SX_ERROR_CODES:
        _sx_assert_not_stored(f"/sxdef/err-{os.getpid()}-", ng, origin, code)
    # The documented bare form /sxdef/<code> (no dash prefix) answers too.
    for code in (404, 503):
        _sx_assert_not_stored("/sxdef/", ng, origin, code)
    # Fixture guard: a no-body status or a hostile-length field is answered
    # as a well-formed 400, never a dropped connection (502 via nginx).
    for bad in ("204", "205", "100", "9" * 4301):
        status, _, _ = fetch_raw(ng.origin_port, f"/sxdef/{bad}")
        assert status == 400, (bad[:8], status)
    path = f"/sxpos/err-{os.getpid()}-404"
    base = origin.hits_for(path)
    s1, b1, h1 = fetch_raw(ng.port, path)
    s2, b2, h2 = fetch_raw(ng.port, path)
    assert s1 == 404 and s2 == 404, (s1, s2)
    assert h1.get("x-ct-status") == "MISS", h1
    assert h2.get("x-ct-status") == "HIT" and h2.get("x-cache") == "HIT", h2
    assert b1 == b2 and b1.startswith("sx-404-"), (b1, b2)
    assert origin.hits_for(path) - base == 1, origin.hits_for(path) - base


def _sx_raw_exchange(port: int, payload: bytes, body_after: bytes = b"") \
        -> tuple[int, str]:
    """One raw HTTP/1.1 exchange (status, header block) for the requests a
    client library refuses to build: an oversized request line or header, a
    declared body past client_max_body_size."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(payload)
        if body_after:
            try:
                sock.sendall(body_after)
            except OSError:
                pass            # nginx may already have answered and closed
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    return int(head.split(" ", 2)[1]), head


def test_nginx_generated_errors_never_cached(ng: Nginx, origin: Origin) -> None:
    """HG-STATUS-ERR-DEFAULT: nginx-generated 413/414/header-too-large and
    limit_req/limit_conn rejections on a default-policy cache_turbo location
    never poison the URL: the next legitimate request is a MISS that reaches
    the origin, answers 200 and is then cached normally. Runs a private
    one-worker nginx (small header buffers, 1k body cap, request/connection
    limits keyed on X-Lim) in front of the shared origin."""
    import pathlib
    import signal
    import tempfile

    port = ng.port + PORT_OFFSETS["status_err_node"]
    load = f"load_module {ng.module};\n" if ng.module else ""
    loc = ("cache_turbo sxerr; cache_turbo_key $arg_k; cache_turbo_valid 30s; "
           "add_header X-CT-Status $cache_turbo_status always; "
           f"proxy_pass http://127.0.0.1:{ng.origin_port};")
    with tempfile.TemporaryDirectory(prefix="status-err-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        (root / "logs").mkdir()
        config = root / "nginx.conf"
        config.write_text(
            f"{load}pid {root}/nginx.pid; daemon off; worker_processes 1;\n"
            f"error_log {root}/error.log notice;\nevents {{}}\nhttp {{\n"
            "  access_log off;\n"
            "  client_header_buffer_size 1k;\n"
            "  large_client_header_buffers 2 1k;\n"
            "  client_max_body_size 1k;\n"
            "  limit_req_zone $http_x_lim zone=sxreq:1m rate=1r/m;\n"
            "  limit_req_status 429;\n"
            "  limit_conn_zone $http_x_lim zone=sxconn:1m;\n"
            "  cache_turbo_zone name=sxerr 2m;\n"
            f"  server {{\n    listen 127.0.0.1:{port};\n"
            f"    location /gen/ {{ {loc} }}\n"
            f"    location /lreq/ {{ limit_req zone=sxreq; {loc} }}\n"
            f"    location /lconn/ {{ limit_conn sxconn 1; {loc} }}\n"
            "  }\n}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c", str(config)]
        with (root / "stderr.log").open("w") as stderr:
            process = spawn_group(command, stdout=subprocess.DEVNULL,
                                  stderr=stderr)
        holder = None
        try:
            ready = False
            for _ in range(100):
                if process.poll() is not None:
                    break                   # exited (e.g. port already bound)
                try:
                    _, _, ready_hdr = fetch(port, "/gen/ready?k=ready")
                except OSError:
                    time.sleep(0.05)
                    continue
                # Only this server adds X-CT-Status; a foreign listener on
                # the port must not pass as ready.
                if "x-ct-status" in ready_hdr:
                    ready = True
                    break
                time.sleep(0.05)
            if not ready:
                raise AssertionError(
                    "status-error server did not start: rc="
                    f"{process.poll()} "
                    + (root / "stderr.log").read_text()[-400:])

            def follow_up(label: str, path: str, needle: str) -> None:
                base = origin.hits_for(needle)
                s1, b1, h1 = fetch(port, path)
                assert s1 == 200, (label, "follow-up status", s1, b1)
                assert h1.get("x-ct-status") == "MISS", (label, h1)
                assert origin.hits_for(needle) - base == 1, (
                    label, "follow-up did not reach the origin")
                s2, b2, h2 = fetch(port, path)
                assert s2 == 200 and b2 == b1, (label, s2, b2, b1)
                assert h2.get("x-ct-status") == "HIT", (label, h2)
                assert origin.hits_for(needle) - base == 1, (
                    label, "control: a 200 must cache on this location")

            host = b"Host: 127.0.0.1\r\nConnection: close\r\n"
            # 413: a declared body over client_max_body_size.
            tag = f"b413-{os.getpid()}"
            status, head = _sx_raw_exchange(
                port, f"GET /gen/x?k={tag} HTTP/1.1\r\n".encode() + host
                + b"Content-Length: 4096\r\n\r\n", b"b" * 4096)
            assert status == 413, (status, head)
            follow_up("413", f"/gen/x?k={tag}", tag)
            # 414: a request line past the header buffer.
            tag = f"u414-{os.getpid()}"
            status, head = _sx_raw_exchange(
                port, f"GET /gen/x?k={tag}&pad={'a' * 2000} HTTP/1.1\r\n"
                .encode() + host + b"\r\n")
            assert status == 414, (status, head)
            follow_up("414", f"/gen/x?k={tag}", tag)
            # header line past the header buffer: nginx maps its internal 494
            # to a plain 400 on the wire (never 431; observed on 1.31.3, see
            # hostile_http.py).  The packet's 431 class: refuse by size,
            # never store.
            tag = f"h431-{os.getpid()}"
            status, head = _sx_raw_exchange(
                port, f"GET /gen/x?k={tag} HTTP/1.1\r\n".encode() + host
                + b"X-Pad: " + b"a" * 2000 + b"\r\n\r\n")
            assert status == 400, (status, head)
            follow_up("431", f"/gen/x?k={tag}", tag)
            # limit_req: drain the X-Lim bucket, then the keyed request is
            # rejected; the unkeyed follow-up is not limited.
            fetch(port, "/lreq/x?k=lr-prime", headers={"X-Lim": "lr"})
            tag = f"lr429-{os.getpid()}"
            status, _, _ = fetch(port, f"/lreq/x?k={tag}",
                                 headers={"X-Lim": "lr"})
            assert status == 429, status
            follow_up("limit_req", f"/lreq/x?k={tag}", tag)
            # limit_conn: hold the one X-Lim slot with a stalled POST body.
            holder = socket.create_connection(("127.0.0.1", port), timeout=10)
            holder.sendall(b"POST /lconn/hold?k=hold HTTP/1.1\r\n" + host
                           + b"X-Lim: lc\r\nContent-Length: 100\r\n\r\n"
                           + b"h" * 10)
            for _ in range(100):
                probe, _, _ = fetch(port, "/lconn/probe?k=probe",
                                    headers={"X-Lim": "lc"})
                if probe == 503:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("limit_conn slot was never held")
            tag = f"lc503-{os.getpid()}"
            status, _, _ = fetch(port, f"/lconn/x?k={tag}",
                                 headers={"X-Lim": "lc"})
            assert status == 503, status
            follow_up("limit_conn", f"/lconn/x?k={tag}", tag)
        finally:
            if holder is not None:
                holder.close()
            process.terminate()
            try:
                shutdown_rc = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                kill_group(process)
                process.wait()
                shutdown_rc = None  # a forced kill is a failed shutdown
        if shutdown_rc not in (0, -signal.SIGTERM):
            error_log = root / "error.log"
            raise AssertionError(
                "status-error server shutdown failed: rc="
                + repr(shutdown_rc) + "\n"
                + (root / "stderr.log").read_text()[-400:]
                + (error_log.read_text(errors="replace")[-800:]
                   if error_log.exists() else ""))


@contextlib.contextmanager
def _ha_private_nginx(ng: Nginx, ports: list[int], locations: str):
    """HG-AUTHORITY-*: a private one-worker nginx with ONE cache_turbo zone
    behind one `server` listening on every port in `ports` (127.0.0.1, plain
    HTTP: the fixture has no TLS listener). The server forwards what the
    authority tests need the origin to echo: the raw Host, $server_port and
    the nginx-resolved $host. Yields once a probe on the first port answers
    through cache_turbo (X-CT-Status present); a clean shutdown is asserted."""
    import pathlib
    import tempfile

    load = f"load_module {ng.module};\n" if ng.module else ""
    listens = "".join(f"    listen 127.0.0.1:{p};\n" for p in ports)
    with tempfile.TemporaryDirectory(prefix="hg-authority-") as directory:
        root = pathlib.Path(directory)
        root.chmod(0o755)
        (root / "logs").mkdir()
        config = root / "nginx.conf"
        config.write_text(
            f"{load}pid {root}/nginx.pid; daemon off; worker_processes 1;\n"
            f"error_log {root}/error.log notice;\nevents {{}}\nhttp {{\n"
            "  access_log off;\n  cache_turbo_zone name=haz 2m;\n"
            f"  server {{\n{listens}"
            "    proxy_set_header Host $http_host;\n"
            "    proxy_set_header X-Forwarded-Port $server_port;\n"
            "    proxy_set_header X-Resolved-Host $host;\n"
            "    cache_turbo_valid 30s;\n"
            "    add_header X-CT-Status $cache_turbo_status always;\n"
            f"{locations}\n  }}\n}}\n")
        command = ng.runner + [str(ng.binary), "-p", directory, "-c", str(config)]
        with (root / "stderr.log").open("w") as stderr:
            process = spawn_group(command, stdout=subprocess.DEVNULL,
                                  stderr=stderr)
        try:
            ready = False
            for _ in range(100):
                if process.poll() is not None:
                    break                   # exited (e.g. port already bound)
                try:
                    _, _, hdr = fetch(ports[0], "/ha-echo/ready/probe")
                except OSError:
                    time.sleep(0.05)
                    continue
                # Only this server adds X-CT-Status; a foreign listener on
                # the port must not pass as ready.
                if "x-ct-status" in hdr:
                    ready = True
                    break
                time.sleep(0.05)
            if not ready:
                raise AssertionError(
                    "authority server did not start: rc="
                    f"{process.poll()} "
                    + (root / "stderr.log").read_text()[-400:])
            yield
        finally:
            process.terminate()
            try:
                shutdown_rc = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                kill_group(process)
                process.wait()
                shutdown_rc = None  # a forced kill is a failed shutdown
        if shutdown_rc not in (0, -signal.SIGTERM):
            error_log = root / "error.log"
            raise AssertionError(
                "authority server shutdown failed: rc=" + repr(shutdown_rc)
                + "\n" + (root / "stderr.log").read_text()[-400:]
                + (error_log.read_text(errors="replace")[-800:]
                   if error_log.exists() else ""))


# README "The cache key": the documented fix for a zone shared by listeners
# that differ in scheme/port.  Dropping $server_port is the config negative
# control of test_authority_scheme_port_key.
_HA_PORT_TEMPLATE = "$scheme$host$server_port$request_uri"


def test_authority_scheme_port_key(ng: Nginx, origin: Origin) -> None:
    """HG-AUTHORITY-SCHEME-PORT: one cache_turbo zone behind two listen ports
    (port only: the fixture has no TLS listener, so scheme separation is not
    exercised here).  The origin echoes X-Forwarded-Port ($server_port), i.e.
    which listener the request came in on.
    (a) Raw default key: documented limit -- the default key has neither
        $scheme nor the listener port, so the same Host + URI via port B is a
        HIT that carries port A's body (README "Scheme and port are not in
        the default key").
    (b) README keyed template: port B is a MISS that reaches the origin and
        gets its own body; each port then HITs its own entry."""
    port_a = ng.port + PORT_OFFSETS["authority_node_a"]
    port_b = ng.port + PORT_OFFSETS["authority_node_b"]
    origin_url = f"http://127.0.0.1:{ng.origin_port}"
    locations = (
        f"    location /ha-echo/ {{ cache_turbo haz; "
        f"proxy_pass {origin_url}/ha-echo/; }}\n"
        f"    location /ha-echo/tpl/ {{ cache_turbo haz; "
        f"cache_turbo_key {_HA_PORT_TEMPLATE}; "
        f"proxy_pass {origin_url}/ha-echo/tpl/; }}")
    host = {"Host": "ha.test"}
    tag = f"{os.getpid()}-sp"
    with _ha_private_nginx(ng, [port_a, port_b], locations):
        # (a) raw default key
        path = f"/ha-echo/raw/{tag}"
        base = origin.hits_for(path)
        _, body_a, hdr_a = fetch(port_a, path, headers=host)
        assert hdr_a.get("x-ct-status") == "MISS", hdr_a
        assert f"port={port_a} " in body_a, body_a
        _, body_b, hdr_b = fetch(port_b, path, headers=host)
        assert hdr_b.get("x-ct-status") == "HIT", (
            "documented limit changed: the raw default key no longer "
            "collides across listener ports", hdr_b, body_b)
        assert body_b == body_a and f"port={port_a} " in body_b, (
            "port B must receive port A's body under the raw default key",
            body_a, body_b)
        assert origin.hits_for(path) - base == 1, origin.hits_for(path) - base
        # (b) README keyed template
        path = f"/ha-echo/tpl/{tag}"
        base = origin.hits_for(path)
        _, tpl_a, hdr_a = fetch(port_a, path, headers=host)
        assert hdr_a.get("x-ct-status") == "MISS", hdr_a
        assert f"port={port_a} " in tpl_a, tpl_a
        _, tpl_b, hdr_b = fetch(port_b, path, headers=host)
        assert hdr_b.get("x-ct-status") == "MISS", (
            "$server_port in the key must separate the listeners", hdr_b)
        assert f"port={port_b} " in tpl_b and tpl_b != tpl_a, (tpl_a, tpl_b)
        assert origin.hits_for(path) - base == 2, origin.hits_for(path) - base
        for port, want in ((port_a, tpl_a), (port_b, tpl_b)):
            _, again, hdr = fetch(port, path, headers=host)
            assert hdr.get("x-ct-status") == "HIT" and again == want, (
                port, hdr, again, want)
        assert origin.hits_for(path) - base == 2, \
            "each listener's own HIT must not reach the origin"


# Key templates of the HG-AUTHORITY-HOST-FORMS locations, both host-bearing as
# the README recommends.  The config negative control swaps them for
# host-less keys ($request_uri / $uri$is_args$args).
_HA_HOST_KEY_REQ = "$scheme$host$request_uri"
_HA_HOST_KEY_URI = "$scheme$host$uri$is_args$args"


def test_authority_host_forms_key_identity(ng: Nginx, origin: Origin) -> None:
    """HG-AUTHORITY-HOST-FORMS: Host spelling variants and an absolute-form
    target whose authority differs from Host.  The origin echoes the Host it
    received and the nginx-resolved $host (X-Resolved-Host).
    Three locations: the raw default key, and two README templates
    (`$scheme$host$request_uri`, `$scheme$host$uri$is_args$args`).
    Oracle: key identity follows `$host` normalization (case folded, trailing
    dot and port dropped; an absolute-form authority beats Host) and no
    request is ever served a body the origin produced for a different
    authority than the one nginx resolved for THAT request."""
    port = ng.port + PORT_OFFSETS["authority_node_a"]
    origin_url = f"http://127.0.0.1:{ng.origin_port}"
    locations = "".join(
        f"    location /ha-echo/{name}/ {{ cache_turbo haz; {key}"
        f"proxy_pass {origin_url}/ha-echo/{name}/; }}\n"
        for name, key in (
            ("ready", ""),       # the fixture's readiness probe
            ("raw", ""),
            ("req", f"cache_turbo_key {_HA_HOST_KEY_REQ}; "),
            ("uri", f"cache_turbo_key {_HA_HOST_KEY_URI}; ")))
    # (label, Host header, absolute-form authority or None, resolved $host)
    forms = (
        ("lower", "example.test", None, "example.test"),
        ("upper", "Example.TEST", None, "example.test"),
        ("dot", "example.test.", None, "example.test"),
        ("port80", "example.test:80", None, "example.test"),
        ("listener", f"example.test:{port}", None, "example.test"),
        ("ipv6", "[::1]", None, "[::1]"),
        ("abs", "b.test", "a.test", "a.test"),
        ("plain-b", "b.test", None, "b.test"),
        ("plain-a", "a.test", None, "a.test"),
    )
    # Observed X-CT-Status per form on the shared path.  The five example.test
    # spellings share ONE entry; [::1], a.test and b.test are their own.  An
    # absolute-form request keys on the request-line authority, not its Host
    # header: it shares the entry of a plain `Host: a.test` request (observed
    # on all three locations: nginx's $request_uri and the raw default URI of
    # an absolute-form request are the path, without the authority) and never
    # the entry of `Host: b.test`.  Forms absent from `expect` HIT.
    expect = {"lower": "MISS", "upper": "HIT", "dot": "HIT", "port80": "HIT",
              "listener": "HIT", "ipv6": "MISS", "abs": "MISS",
              "plain-b": "MISS"}
    tag = f"{os.getpid()}-hf"

    def request(name: str, label: str, host: str, abs_auth: str | None,
                path: str):
        target = f"http://{abs_auth}{path}" if abs_auth else path
        status, body, hdr = fetch_raw(port, target, headers={"Host": host})
        assert status == 200, (name, label, status, body)
        return body, hdr.get("x-ct-status")

    def resolved(body: str) -> str:
        return re.search(r" resolved=(\S+)", body).group(1)

    with _ha_private_nginx(ng, [port], locations):
        for name in ("raw", "req", "uri"):
            # Table check: a never-cached nonce path per form shows what
            # nginx really resolved, independent of any cache entry.
            for label, host, abs_auth, want in forms:
                body, status = request(
                    name, label, host, abs_auth,
                    f"/ha-echo/{name}/{tag}-nonce-{label}")
                assert status == "MISS", (name, label, status)
                assert resolved(body) == want, (name, label, body, want)
            # Oracle: one shared path under every form, in table order.
            path = f"/ha-echo/{name}/{tag}-shared"
            for label, host, abs_auth, want in forms:
                body, status = request(name, label, host, abs_auth, path)
                assert resolved(body) == want, (
                    "served a body the origin produced for another "
                    "authority", name, label, want, body)
                want_status = expect.get(label, "HIT")
                assert status == want_status, (name, label, status, want_status)


def test_default_status_policy_never_stores_redirects(ng: Nginx,
                                                      origin: Origin) -> None:
    """HG-STATUS-3XX-DEFAULT: on a location with the default status policy an
    origin 301/302/307/308 is never stored: two GETs of one URL both reach the
    origin, each carries its own Location and neither is a HIT. (Opt-in
    redirect caching is test_redirect_cache_and_trusted_hop_config.)"""
    for code in (301, 302, 307, 308):
        path = f"/sxdef/redir-{os.getpid()}-{code}"
        base = origin.hits_for(path)
        got = [fetch_raw(ng.port, path) for _ in range(2)]
        for i, (status, _body, hdr) in enumerate(got):
            assert status == code, (code, i, status)
            assert hdr.get("location", "").startswith("/dest-"), (code, i, hdr)
            assert hdr.get("x-ct-status") != "HIT" and \
                hdr.get("x-cache") != "HIT", (code, i, hdr)
        assert got[0][2]["location"] != got[1][2]["location"], (
            code, "second Location is a replay", got)
        assert origin.hits_for(path) - base == 2, (
            code, "origin not contacted twice", origin.hits_for(path) - base)


def test_redirect_cache_and_trusted_hop_config(ng: Nginx, origin: Origin) -> None:
    """Opt-in redirects retain their Location and each URI has its own entry.

    Check the documented trusted-hop settings as configuration text.
    """
    lines = trusted_hop_template().splitlines()
    expected = {
        ("forwarded", '"";'),
        ("x-forwarded-for", "$remote_addr;"),
        ("x-forwarded-host", "$host;"),
        ("x-forwarded-proto", "$scheme;"),
        ("x-forwarded-port", "$server_port;"),
        ("x-forwarded-prefix", '"";'),
        ("x-original-url", '"";'),
        ("x-rewrite-url", '"";'),
    }
    actual = {(name.lower(), value) for _, name, value in (line.split() for line in lines)}
    assert len(lines) == len(expected) and actual == expected, actual

    cases = (
        (f"/sxpos/redirect-{os.getpid()}-301", 301, "/dest-301"),
        (f"/sxpos/redirect-{os.getpid()}-302", 302, "/dest-302"),
    )
    baseline = {path: origin.hits_for(path) for path, _, _ in cases}
    for phase in ("MISS", "HIT"):
        for path, expected_status, expected_location in cases:
            status, _, headers = fetch_raw(ng.port, path)
            assert status == expected_status, (path, phase, status)
            assert headers.get("location") == expected_location, (path, phase, headers)
            assert headers.get("x-ct-status") == phase, (path, phase, headers)
            assert (headers.get("x-cache") == "HIT") == (phase == "HIT"), (
                path, phase, headers)
            contacts = origin.hits_for(path) - baseline[path]
            assert contacts == 1, (path, phase, contacts)


_HGFOR_STATUS_VOCAB = {"HIT", "STALE", "BYPASS", "EXPIRED", "MISS"}
_HGFOR_REASON_VOCAB = {"FRESH", "STALE", "STALE-IF-ERROR", "STALE-BREAKER",
                       "BREAKER-503", "LOCK-503"}
_HGFOR_MARKERS = ("HGMKKEY", "HGMKCOOKIE", "HGMKTOKEN", "HGMKHOST")


def test_status_vars_carry_only_vocabulary(ng: Nginx) -> None:
    """HG-FOR-REASON-SAFE: $cache_turbo_status and $cache_turbo_serve_reason
    (echoed as X-CT-Status / X-CT-Reason and written to the hgfor access log)
    carry only their fixed vocabulary, or nothing/"-", on the auth, cookie,
    method-override and Vary-unsafe bypass/refuse paths, with distinctive
    attacker bytes in the cache key (host + URI), cookie value, token and Host.
    Each header value and each log line is one vocabulary member and none of
    the marker bytes; the log's status also equals the header's, so the log
    check cannot pass on an unrelated line.

    Negative control: put a request byte into the echo (for example
    `add_header X-CT-Status "$cache_turbo_status$http_cookie"` on /hgfor/) and
    the cookie requests turn this test red by exit code."""
    import re
    host = {"Host": "hgmkhost.example"}
    tok = {"Authorization": "Bearer HGMKTOKEN"}
    ck_bypass = {"Cookie": "hgforsess=HGMKCOOKIE"}
    ck_plain = {"Cookie": "other=HGMKCOOKIE; hgmk=HGMKTOKEN"}
    reqs = [
        ("auth", "/hgfor/auth-HGMKKEY?t=HGMKTOKEN", {**host, **tok}),
        ("cookie-bypass", "/hgfor/ckb-HGMKKEY", {**host, **ck_bypass}),
        ("cookie-plain", "/hgfor/ckp-HGMKKEY", {**host, **ck_plain}),
        ("set-cookie", "/hgfor/setcookie-HGMKKEY", {**host, **ck_plain}),
        ("override-post", "/hgfor/ovr1-HGMKKEY",
         {**host, "X-HTTP-Method-Override": "POST"}),
        ("override-marker", "/hgfor/ovr2-HGMKKEY",
         {**host, "X-Method-Override": "HGMKTOKEN"}),
        ("override-delete", "/hgfor/ovr3-HGMKKEY",
         {**host, "X-HTTP-Method": "DELETE", **tok}),
        ("vary-unsafe", "/hgfor/vary-HGMKKEY?v=cs",
         {**host, "Accept-Charset": "HGMKTOKEN"}),
        ("vary-cookie", "/hgfor/varyck-HGMKKEY?v=ck", {**host, **ck_plain}),
        ("vary-star", "/hgfor/varystar-HGMKKEY?v=star", host),
        ("vary-mix", "/hgfor/varymix-HGMKKEY?v=mix", {**host, **ck_plain}),
        ("control-miss", "/hgfor/plain-HGMKKEY", host),
        ("control-hit", "/hgfor/plain-HGMKKEY", host),
    ]
    unsafe0 = _admin_stat(ng, "refuse_vary_unsafe")
    log_path = ng.root / "logs" / "hgfor.log"
    log_before = len(log_path.read_text().splitlines()) \
        if log_path.exists() else 0
    seen = []
    for name, path, headers in reqs:
        status, _, h = fetch_raw(ng.port, path, headers=headers)
        assert status == 200, f"{name}: unexpected status {status}"
        st, rs = h.get("x-ct-status"), h.get("x-ct-reason")
        assert st is None or st in _HGFOR_STATUS_VOCAB, \
            f"{name}: X-CT-Status outside vocabulary: {st!r}"
        assert rs is None or rs in _HGFOR_REASON_VOCAB, \
            f"{name}: X-CT-Reason outside vocabulary: {rs!r}"
        for field, val in (("X-CT-Status", st), ("X-CT-Reason", rs)):
            for mk in _HGFOR_MARKERS:
                assert mk.lower() not in (val or "").lower(), \
                    f"{name}: {field} leaked request bytes {mk}: {val!r}"
        seen.append((name, st))
    states = {st for _, st in seen}
    # Vacuity: the paths really exercised the bypass, miss and hit arms, and
    # the Vary-unsafe refusal counter moved (the refuse path was reached).
    assert {"MISS", "HIT", "BYPASS"} <= states, f"arms not exercised: {seen}"
    assert dict(seen)["control-miss"] == "MISS" \
        and dict(seen)["control-hit"] == "HIT", seen
    assert dict(seen)["cookie-bypass"] == "BYPASS", seen
    assert _admin_stat(ng, "refuse_vary_unsafe") - unsafe0 >= 1, \
        "vary-unsafe request did not reach the refuse path"

    # Access log: one vocabulary-only line per request, equal to the header.
    log = ng.root / "logs" / "hgfor.log"
    deadline = time.monotonic() + 5.0
    lines: list[str] = []
    while time.monotonic() < deadline:
        lines = log.read_text().splitlines() if log.exists() else []
        lines = lines[log_before:]
        if len(lines) >= len(reqs):
            break
        time.sleep(0.05)
    assert len(lines) == len(reqs), f"hgfor log has {len(lines)} lines: {lines}"
    pat = re.compile(r"^hgfor st=\[([A-Z-]+)\] rs=\[([A-Z0-9-]+)\]$")
    for (name, st), line in zip(seen, lines, strict=True):
        m = pat.match(line)
        assert m, f"{name}: log line is not vocabulary-shaped: {line!r}"
        lst, lrs = m.groups()
        assert lst == "-" or lst in _HGFOR_STATUS_VOCAB, (name, line)
        assert lrs == "-" or lrs in _HGFOR_REASON_VOCAB, (name, line)
        assert lst == (st or "-"), f"{name}: log status {lst} != header {st}"
        for mk in _HGFOR_MARKERS:
            assert mk.lower() not in line.lower(), (name, line)


def test_identity_probe_script(ng: Nginx) -> None:
    """HG-FOR-CANARY: contrib/cache-turbo-identity-probe.py exits 0 on locations
    that keep two identities apart (Authorization built-in veto; the session
    cookie bypass + no_store pair) and nonzero with a LEAK verdict on a
    deliberately leaking fixture whose key omits the identity header (X-User)
    and which no veto covers. The leaking location is the in-test negative
    control and must stay red. The leak is also confirmed without the probe
    (a direct fetch as bob receives alice's body), so the verdict cannot be a
    probe artifact. Argument and transport errors exit 2.

    Vacuity control: disable the probe's compare logic (for example make
    check_round return no findings) and the leak case returns 0, turning this
    test red by exit code."""
    import pathlib
    import socket
    import subprocess
    import sys
    probe = pathlib.Path(__file__).resolve().parents[3] / "contrib" \
        / "cache-turbo-identity-probe.py"
    assert probe.is_file(), f"probe script missing: {probe}"

    def run(path: str, a: list[str], b: list[str], port: int | None = None):
        cmd = [sys.executable, "-I", str(probe),
               f"http://127.0.0.1:{port or ng.port}{path}", "--timeout", "10"]
        for h in a:
            cmd += ["-A", h]
        for h in b:
            cmd += ["-B", h]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    for name, path, a, b in (
        ("auth", "/hgcanary/safe/auth", ["Authorization: Bearer alice"],
         ["Authorization: Bearer bob"]),
        ("cookie", "/hgcanary/safe/cookie", ["Cookie: hgsess=alice"],
         ["Cookie: hgsess=bob"]),
    ):
        rc, out, err = run(path, a, b)
        assert rc == 0 and out.startswith("OK ") and "\n" not in out, \
            f"{name}: separated identities must exit 0 with one OK line: " \
            f"rc={rc} out={out!r} err={err!r}"
        # Identity oracle: the origin really answers per identity here.
        _, body, _ = fetch_raw(ng.port, path, headers=dict(
            h.split(": ", 1) for h in b))
        assert body.strip().startswith("canary") and "bob" in body \
            and "alice" not in body, f"{name}: bob's body is not bob's: {body!r}"

    rc, out, err = run("/hgcanary/leak/u1", ["X-User: alice"], ["X-User: bob"])
    assert rc == 1 and out.startswith("LEAK ") and "\n" not in out \
        and "received" in out and "body" in out, \
        f"leaking fixture must exit 1 with a LEAK line: rc={rc} out={out!r} " \
        f"err={err!r}"
    status, body, hdrs = fetch_raw(ng.port, "/hgcanary/leak/u1",
                                   headers={"X-User": "bob"})
    assert status == 200 and "user=[alice]" in body \
        and hdrs.get("x-ct-status") == "HIT", \
        f"fixture is not actually leaking: {status} {body!r} {hdrs}"

    rc, out, _ = run("/hgcanary/safe/auth", ["X-User: same"], ["X-User: same"])
    assert rc == 2 and out.startswith("ERROR "), (rc, out)
    rc, out, _ = run("/hgcanary/safe/auth", ["Cookie: a=1"], [])
    assert rc == 2 and out.startswith("ERROR "), (rc, out)
    rc, out, _ = run("/hgcanary/safe/redir", ["Cookie: a=1"], ["Cookie: b=1"])
    assert rc == 2 and out.startswith("ERROR ") and "status 301" in out, \
        f"a redirect must not read as a leak verdict: {rc} {out!r}"
    rc, out, _ = run("/hgcanary-nolocation/x", ["Cookie: a=1"], ["Cookie: b=1"])
    assert rc == 2 and out.startswith("ERROR ") and "status 404" in out, \
        f"an error status must not read as a leak verdict: {rc} {out!r}"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    rc, out, _ = run("/x", ["Cookie: a=1"], ["Cookie: b=1"], port=dead)
    assert rc == 2 and out.startswith("ERROR "), (rc, out)
