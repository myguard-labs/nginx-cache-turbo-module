"""cache-turbo runtime tests: a page that is in the cache but may not go to
this request.

A page fetched for a HEAD request may not answer a GET request, one that is
not marked shareable may not go to a visitor with a login, and one kept for an
open breaker may not go out in any other way. Such a request is a miss: only
one of a crowd asks the backend, an open breaker keeps all of them away from
it, and only-if-cached gets 504. Every test counts the fetches.
Tests live here; the fixtures and helpers stay in test_runtime_base and place.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import pathlib
import time
from collections.abc import Iterator

from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, MemcachedServer, Nginx, RedisServer

from areas.place import _PL_CROWD, _PlBackend, _PlNode

_RF_PREFIX = "refusal-"
_RF_VALID = 4           # seconds, for the sites with "stale" in the name
_RF_OPEN = 3            # seconds an open breaker waits before it probes
_RF_LOGIN = {"Authorization": "Basic eDp5"}
_RF_ONLY = {"Cache_Control": "only-if-cached"}
_RF_HEAD = "cache_turbo_store_head on;"
_RF_AUTH = "cache_turbo_serve_authorized on;"
_RF_FRESH = "cache_turbo_valid 60s;"
# beta: the first visitor of a stale page refreshes it
_RF_STALE = (f"cache_turbo_valid {_RF_VALID}s; cache_turbo_stale_mult 8; "
             "cache_turbo_beta 100000;")
# past its stale time after 2s, and then kept for an outage
# (1s would leave no time to see it in the cache: whole seconds count)
_RF_KEPT = ("cache_turbo_valid 2s; cache_turbo_stale_mult 1; "
            "cache_turbo_keep_stale 60s;")
_RF_BREAKER = ("cache_turbo_breaker on; cache_turbo_breaker_threshold 2; "
               "cache_turbo_breaker_window 60s; cache_turbo_breaker_open ")

# site: directives. A site with a breaker has a zone of its own.
_RF_SITES = {
    "fresh": f"{_RF_FRESH} {_RF_HEAD}",
    "stale": f"{_RF_STALE} {_RF_HEAD}",
    "stale-inline": f"{_RF_STALE} {_RF_HEAD} "
                    "cache_turbo_background_update off;",
    "auth-fresh": f"{_RF_FRESH} {_RF_AUTH}",
    "auth-stale": f"{_RF_STALE} {_RF_AUTH}",
    "auth-head": f"{_RF_FRESH} {_RF_AUTH} {_RF_HEAD}",
    # a lease that is not given back shows: waiters stand for lock_timeout
    "partial": f"{_RF_FRESH} {_RF_HEAD} cache_turbo_lock_ttl 30s; "
               "cache_turbo_lock_timeout 10s;",
    "wait": f"{_RF_KEPT} {_RF_HEAD} cache_turbo_lock_timeout 1s; "
            "location = /stats { cache_turbo_admin rf; }",
    **{f"open-{name}": f"{text} {_RF_HEAD} {_RF_AUTH} {_RF_BREAKER} 60s;"
       for name, text in (("fresh", _RF_FRESH), ("stale", _RF_STALE),
                          ("kept", _RF_KEPT))},
    "outage": f"{_RF_KEPT} cache_turbo_bypass_stale_uri /b; "
              f"{_RF_BREAKER} {_RF_OPEN}s;",
}


def _rf_l2_for(text: str, l2: str) -> str:
    """A site with a lock_ttl of its own keeps it."""
    if "cache_turbo_lock_ttl" in text:
        return l2.replace("cache_turbo_lock_ttl 1s;", "")
    return l2


def _rf_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               rf: _PlNode, l2: str) -> str:
    load = f"load_module {module};\n" if module else ""
    own = [name for name, text in _RF_SITES.items() if _RF_BREAKER in text]
    zones = "".join(f"    cache_turbo_zone name=rf-{name} 1m;\n"
                    for name in own)
    servers = "".join(
        f"    server {{\n        listen 127.0.0.1:{port};\n"
        f"        server_name {name};\n"
        f"        cache_turbo {f'rf-{name}' if name in own else 'rf'};\n"
        f"        {_rf_l2_for(text, l2)}\n        {text}\n"
        f"        location / {{ proxy_set_header Host $host; "
        f"proxy_pass http://127.0.0.1:{rf.a.port}; }}\n    }}\n"
        for name, text in _RF_SITES.items())
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 512; }}

http {{
    access_log off;
    cache_turbo_zone name=rf 4m;
{zones}
{servers}}}
"""


@contextlib.contextmanager
def _rf_node(ng: Nginx, l2: str = "") -> Iterator[_PlNode]:
    """One-worker nginx with its own backend. It borrows the fault_alloc port:
    the node lives only inside its own test."""
    root = ng.root.parent / "refusal"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)
    rf = _PlNode(node)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        for name in ("conf", "logs"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "conf" / "nginx.conf").write_text(
            _rf_config(root, node.port, node.module, rf, l2),
            encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield rf
        node.stop()
        node.assert_clean_logs()
    finally:
        try:
            node.stop()
        finally:
            rf.close()


def _rf_redis(redis: RedisServer) -> str:
    redis.cli("FLUSHALL")
    return (f"cache_turbo_redis 127.0.0.1:{redis.port} "
            f"prefix={_RF_PREFIX} timeout=1s; cache_turbo_lock_ttl 1s;")


def _rf_memcached(mc: MemcachedServer) -> str:
    mc.command(b"flush_all\r\n")
    return (f"cache_turbo_memcached 127.0.0.1:{mc.port} "
            f"prefix={_RF_PREFIX} timeout=1s;")


def _rf_settle(rf: _PlNode, site: str, want: int) -> None:
    """Wait until the backend of `site` has seen `want` fetches in all, and
    the last page is stored."""
    deadline = time.monotonic() + 10
    while rf.a.count(site) < want and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.3)


def _rf_page(rf: _PlNode, site: str, path: str, method: str = "HEAD") -> None:
    """Put a page in the cache that a request of the other kind may not have:
    made by HEAD (refused to GET) or by GET (refused to a login)."""
    before = rf.a.count(site)
    first = rf.get(site, path, method=method)
    assert first[0] == 200 and first[2] != "HIT", (site, path, first)
    # HEAD: the page is fetched behind the answer
    _rf_settle(rf, site, before + (2 if method == "HEAD" else 1))
    again = rf.get(site, path, method=method)
    assert again[0] == 200 and again[2] == "HIT", \
        f"control: {site} {path} is not in the cache: {again}"


def _rf_from_l2(rf: _PlNode, l2: str) -> None:
    """With an L2: start again, so that the pages can only come from there."""
    if l2:
        rf.node.stop()
        time.sleep(1.2)         # past cache_turbo_lock_ttl
        rf.node.start()


def _rf_trip(rf: _PlNode, site: str) -> None:
    """Open the breaker of `site`."""
    rf.a.status[site] = 500
    for n in (1, 2):
        assert rf.get(site, f"/trip/{n}")[0] == 500, (site, n)
    asked = rf.a.count(site)
    assert rf.get(site, "/trip/3")[0] == 503, f"control: {site}: breaker open"
    assert rf.a.count(site) == asked, f"control: {site}: backend asked"


def _rf_crowd(rf: _PlNode, site: str, path: str, wrong: list[str],
              most: int = 1, **headers: str) -> None:
    """A crowd of GET requests: everybody gets a page, with at most `most`
    fetches and at least one."""
    fetches, _, answers = rf.crowd(site, path, want=1, **headers)
    print(f"{site} {path}: {fetches} fetches, limit {most}, "
          f"{rf.a.peak[site]} at the same time")
    assert {a[0] for a in answers} == {200}, (site, path, answers)
    assert all(a[1].startswith("A") for a in answers), (site, path, answers)
    if not 1 <= fetches <= most:
        wrong.append(f"{site} {path}: {fetches} fetches, limit {most}")


def _rf_head_fresh(ng: Nginx, l2: str = "") -> None:
    """A crowd of GET requests for a fresh page made by HEAD: one fetch, and
    its page takes over."""
    wrong: list[str] = []
    with _rf_node(ng, l2) as rf:
        _rf_page(rf, "fresh", "/a/1")
        _rf_from_l2(rf, l2)
        _rf_crowd(rf, "fresh", "/a/1", wrong)
        assert rf.get("fresh", "/a/1")[2] == "HIT", "the new page is cached"
    assert not wrong, wrong


def test_refusal_head_page_fresh(ng: Nginx) -> None:
    _rf_head_fresh(ng)


def test_refusal_head_page_fresh_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_head_fresh(ng, _rf_redis(redis))


def test_refusal_head_page_fresh_memcached(ng: Nginx,
                                           mc: MemcachedServer) -> None:
    _rf_head_fresh(ng, _rf_memcached(mc))


def _rf_head_stale(ng: Nginx, l2: str = "") -> None:
    """The same with a stale page, by one visitor and by a crowd: one fetch,
    not a refresh and a fetch for the visitor."""
    wrong: list[str] = []
    sites = ("stale", "stale-inline")
    with _rf_node(ng, l2) as rf:
        for site in sites:
            for path in ("/a/1", "/a/2"):
                _rf_page(rf, site, path)
        time.sleep(_RF_VALID + 0.5)
        for site in sites:
            before = rf.a.count(site)
            got = rf.get(site, "/a/1")
            time.sleep(0.5)
            fetches = rf.a.count(site) - before
            print(f"{site} one visitor: {fetches} fetches")
            assert got[0] == 200 and got[1].startswith("A"), (site, got)
            if fetches != 1:
                wrong.append(f"{site}, one visitor: {fetches} fetches")
        # these pages are still stale: nobody asked for them
        for site in sites:
            _rf_crowd(rf, site, "/a/2", wrong)
    assert not wrong, wrong


def test_refusal_head_page_stale(ng: Nginx) -> None:
    _rf_head_stale(ng)


def test_refusal_head_page_stale_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_head_stale(ng, _rf_redis(redis))


def _rf_trace(backend: _PlBackend, site: str):
    """Record one site's bounded diagnostic events while backend.lock is held."""
    events: list[tuple] = []
    dropped = [0]

    def observe(host: str, event: str, sequence: int) -> None:
        if host != site:
            return
        if len(events) >= 512:
            dropped[0] += 1
            return
        hits = (sum(1 for name, _ in backend.hits if name == site)
                if not sequence else None)
        events.append((event, time.monotonic(), sequence, backend.now[site],
                       backend.peak[site], hits))

    return observe, events, dropped


def _rf_peak(backend: _PlBackend, site: str, event: str, trace: bool) -> int:
    if trace:
        with backend.lock:
            peak = backend.peak[site]
            if backend.observer is not None:
                backend.observer(site, event, 0)
            return peak
    return backend.peak[site]


def _rf_login_crowd(ng: Nginx, l2: str = "", *, trace: bool = False) -> None:
    """Visitors with a login, on a page they may not have. Their answers are
    not stored, so the limit is what a page that is not cached costs."""
    wrong: list[str] = []
    with _rf_node(ng, l2) as rf:
        for site in ("auth-fresh", "auth-stale"):
            _rf_page(rf, site, "/a/1", "GET")
        _rf_from_l2(rf, l2)
        time.sleep(_RF_VALID + 0.5)
        for site in ("auth-fresh", "auth-stale"):
            if trace:
                observe, events, dropped = _rf_trace(rf.a, site)
                with rf.a.lock:
                    rf.a.observer = observe
            cold = rf.crowd(site, "/none", want=_PL_CROWD, **_RF_LOGIN)[0]
            peak = _rf_peak(rf.a, site, "cold-sample", trace)
            print(f"{site} not cached: {cold} fetches, {peak} at the same time")
            _rf_crowd(rf, site, "/a/1", wrong, cold, **_RF_LOGIN)
            # with Redis some give up waiting at once; their number varies
            stale_peak = _rf_peak(rf.a, site, "stale-sample", trace)
            overlap = stale_peak > peak + 2
            if overlap:
                wrong.append(f"{site}: {stale_peak} fetches at the same "
                             f"time, {peak} for a page that is not cached")
            if trace:
                with rf.a.lock:
                    rf.a.observer = None
                if overlap:
                    print(f"{site} compared peaks: cold={peak}, stale={stale_peak}")
                    print(f"{site} overlap trace (event, monotonic, "
                          f"sequence, active, peak, hits): "
                          f"{events}; dropped={dropped[0]}")
    assert not wrong, wrong


def test_refusal_login(ng: Nginx) -> None:
    _rf_login_crowd(ng)


def test_refusal_login_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_login_crowd(ng, _rf_redis(redis), trace=True)


def _rf_open_breaker(ng: Nginx, name: str, l2: str = "") -> None:
    """The breaker is open and the page may not go to this request: 503, and
    nobody asks the backend. Who may have the page still gets it."""
    site, wrong = f"open-{name}", []
    with _rf_node(ng, l2) as rf:
        _rf_page(rf, site, "/h/1")
        _rf_page(rf, site, "/g/1", "GET")
        _rf_from_l2(rf, l2)
        time.sleep({"fresh": 0, "stale": _RF_VALID, "kept": 2}[name] + 0.5)
        _rf_trip(rf, site)
        asked = rf.a.count(site)
        for path, method in (("/h/1", "HEAD"), ("/g/1", "GET")):
            got = rf.get(site, path, method=method)
            assert got[0] == 200, f"control: {site} {path} {method}: {got}"
        time.sleep(0.3)
        # a stale page may be refreshed here, which is not this test's subject
        control = rf.a.count(site) - asked
        for path, headers in (("/h/1", {}), ("/g/1", _RF_LOGIN)):
            before = rf.a.count(site)
            got = rf.get(site, path, **headers)
            time.sleep(0.3)
            fetches = rf.a.count(site) - before
            print(f"{site} {path}: {got[0]}, {fetches} fetches "
                  f"(controls {control})")
            if (got[0], fetches) != (503, 0):
                wrong.append(f"{site} {path}: {got}, {fetches} fetches")
    assert not wrong, wrong


def test_refusal_open_breaker_fresh(ng: Nginx) -> None:
    _rf_open_breaker(ng, "fresh")


def test_refusal_open_breaker_stale(ng: Nginx) -> None:
    _rf_open_breaker(ng, "stale")


def test_refusal_open_breaker_kept(ng: Nginx) -> None:
    _rf_open_breaker(ng, "kept")


def test_refusal_open_breaker_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_open_breaker(ng, "fresh", _rf_redis(redis))


def _rf_only_if_cached(ng: Nginx, l2: str = "") -> None:
    """only-if-cached and a page that may not go to this request: 504, and
    nobody asks the backend."""
    wrong: list[str] = []
    pages = (("fresh", "HEAD", {}), ("stale", "HEAD", {}),
             ("auth-fresh", "GET", _RF_LOGIN), ("auth-stale", "GET", _RF_LOGIN))
    with _rf_node(ng, l2) as rf:
        assert rf.get("fresh", "/none", **_RF_ONLY)[0] == 504, "control"
        for site, method, _ in pages:
            _rf_page(rf, site, "/a/1", method)
        _rf_from_l2(rf, l2)
        time.sleep(_RF_VALID + 0.5)
        for site, _, headers in pages:
            before = rf.a.count(site)
            got = rf.get(site, "/a/1", **_RF_ONLY, **headers)
            time.sleep(0.3)
            fetches = rf.a.count(site) - before
            print(f"{site}: {got[0]}, {fetches} fetches")
            if (got[0], fetches) != (504, 0):
                wrong.append(f"{site}: {got}, {fetches} fetches")
    assert not wrong, wrong


def test_refusal_only_if_cached(ng: Nginx) -> None:
    _rf_only_if_cached(ng)


def test_refusal_only_if_cached_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_only_if_cached(ng, _rf_redis(redis))


def test_refusal_only_if_cached_open_breaker(ng: Nginx) -> None:
    """The breaker is open and the kept page may not go to this request: an
    only-if-cached request gets 504, and nobody asks the backend."""
    site, wrong = "open-kept", []
    with _rf_node(ng) as rf:
        _rf_page(rf, site, "/h/1")
        _rf_page(rf, site, "/g/1", "GET")
        time.sleep(2.5)         # past the stale time
        _rf_trip(rf, site)
        asked = rf.a.count(site)
        got = rf.get(site, "/g/1", **_RF_ONLY)
        assert got[0] == 200, ("control: who may have it", got)
        for path, headers in (("/h/1", {}), ("/g/1", _RF_LOGIN)):
            got = rf.get(site, path, **_RF_ONLY, **headers)
            time.sleep(0.3)
            fetches = rf.a.count(site) - asked
            print(f"{path}: {got[0]}, {fetches} fetches")
            if (got[0], fetches) != (504, 0):
                wrong.append(f"{path}: {got}, {fetches} fetches")
            asked = rf.a.count(site)
    assert not wrong, wrong


def test_refusal_wait_timeout(ng: Nginx) -> None:
    """A visitor waits for another one's fetch of an expired page that it may
    not have, and gives up: it asks the backend, and the page is not counted as
    served on error."""
    site = "wait"
    with _rf_node(ng) as rf:
        def sie_serves() -> int:
            reply = rf.get(site, "/stats")
            assert reply[0] == 200, reply
            return json.loads(reply[1])["sie_serves"]

        _rf_page(rf, site, "/a/1")
        time.sleep(3.5)         # past the stale time
        rf.a.delay = 3.0
        served, before = sie_serves(), rf.a.count(site)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            first = pool.submit(rf.get, site, "/a/1")
            deadline = time.monotonic() + 5
            while rf.a.count(site) == before and time.monotonic() < deadline:
                time.sleep(0.02)
            assert rf.a.count(site) == before + 1, "control: being fetched"
            second = pool.submit(rf.get, site, "/a/1")
            answers = [first.result(), second.result()]
        rf.a.delay = 0.05
        assert {a[0] for a in answers} == {200}, answers
        assert answers[0][1] != answers[1][1], ("control: it gave up", answers)
        fetches = rf.a.count(site) - before
        counted = sie_serves() - served
        print(f"{fetches} fetches, {counted} counted as served on error")
        assert (fetches, counted) == (2, 0), (fetches, counted, answers)


def test_refusal_head_login(ng: Nginx) -> None:
    """HEAD with a login, on a page it may not have: the backend gets the HEAD
    and nothing more, and the page stays for those who may have it."""
    site = "auth-head"
    with _rf_node(ng) as rf:
        _rf_page(rf, site, "/a/1", "GET")
        page = rf.get(site, "/a/1")[1]
        before = rf.a.count(site)
        assert rf.get(site, "/a/1", method="HEAD", **_RF_LOGIN)[0] == 200
        time.sleep(0.8)         # for a fetch behind the answer
        fetches = rf.a.count(site) - before
        got = rf.get(site, "/a/1")
        after = rf.a.count(site) - before - fetches
        print(f"HEAD with a login: {fetches} fetches, then {after}")
        assert (fetches, after) == (1, 0) and got == (200, page, "HIT"), \
            (fetches, after, got)


def test_refusal_partial_answer(ng: Nginx) -> None:
    """The one that fetches a refused page gets 206 or 304, which is not
    stored: the next visitors do not wait for its lease to run out."""
    site, wrong = "partial", []
    with _rf_node(ng) as rf:
        rf.a.etag.add(site)
        for path, status, header in (
                ("/a/1", 206, {"Range": "bytes=0-0"}),
                ("/a/2", 304, {"If_None_Match": '"t"'})):
            _rf_page(rf, site, path)
            if status == 206:
                rf.a.status[site] = 206
            got = rf.get(site, path, **header)
            rf.a.status.pop(site, None)
            assert got[0] == status, (path, got)
            start = time.monotonic()
            _rf_crowd(rf, site, path, wrong)
            took = time.monotonic() - start
            print(f"{path} after {status}: {took:.1f}s")
            if took > 6:
                wrong.append(f"{path} after {status}: {took:.1f}s")
    assert not wrong, wrong


def test_refusal_after_waiting(ng: Nginx) -> None:
    """GET requests wait for a fetch that a HEAD request started. They may not
    have its page, so one of them fetches again."""
    wrong: list[str] = []
    with _rf_node(ng) as rf:
        rf.a.delay = 1.0
        assert rf.get("fresh", "/a/1", method="HEAD")[0] == 200
        deadline = time.monotonic() + 5
        while rf.a.count("fresh") < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert rf.a.count("fresh") == 2, "control: the page is being fetched"
        _rf_crowd(rf, "fresh", "/a/1", wrong)
    assert not wrong, wrong


def test_refusal_breaker_page_after_error(ng: Nginx) -> None:
    """cache_turbo_bypass_stale_uri: the page is for an open breaker only. The
    request that asks whether the backend works again gets the backend's error,
    not this page as stale-if-error."""
    site = "outage"
    with _rf_node(ng) as rf:
        for path in ("/b/1", "/n/1"):
            assert rf.get(site, path)[0] == 200, path
        time.sleep(2.5)         # past the stale time
        _rf_trip(rf, site)
        opened = time.monotonic()
        got = rf.get(site, "/b/1")
        assert got[0] == 200 and got[2] == "STALE-BREAKER", ("control", got)
        time.sleep(max(0.0, opened + _RF_OPEN + 0.2 - time.monotonic()))
        before = rf.a.count(site)
        got = rf.get(site, "/b/1")
        assert rf.a.count(site) == before + 1, "control: the probe"
        print(f"probe of a breaker-only page: {got}")
        assert got[0] == 500 and got[2] != "STALE-IF-ERROR", got


def test_refusal_controls(ng: Nginx) -> None:
    """Who may have the page gets it: a fresh one without a fetch, a stale one
    with one fetch behind it, and a kept one when the backend fails."""
    with _rf_node(ng) as rf:
        _rf_page(rf, "fresh", "/h/1")
        _rf_page(rf, "fresh", "/g/1", "GET")
        before = rf.a.count("fresh")
        for path, method in (("/h/1", "HEAD"), ("/g/1", "HEAD"),
                             ("/g/1", "GET")):
            got = rf.get("fresh", path, method=method)
            assert got[0] == 200 and got[2] == "HIT", (path, method, got)
        fetches, _, answers = rf.crowd("fresh", "/g/1")
        assert {a[2] for a in answers} == {"HIT"} and fetches == 0, \
            (fetches, answers)
        assert rf.a.count("fresh") == before

        _rf_page(rf, "stale", "/g/1", "GET")
        # one whole second past the fresh time, or nobody refreshes yet
        time.sleep(_RF_VALID + 1.2)
        fetches, _, answers = rf.crowd("stale", "/g/1", want=1)
        assert {a[0] for a in answers} == {200} and fetches == 1, \
            (fetches, answers)
        assert "STALE" in {a[2] for a in answers}, answers

        page = rf.get("outage", "/n/1")
        assert page[0] == 200, page
        time.sleep(2.5)         # past the stale time
        rf.a.status["outage"] = 500
        got = rf.get("outage", "/n/1")
        assert got == (200, page[1], "STALE-IF-ERROR"), got
