"""cache-turbo runtime tests: a page is only served at the place in the
configuration where it was made.

try_files, index and error_page take a request to another location, which may
have access rules of its own. A page made there must not be given out before
those rules have run, and the way there must not cost extra backend fetches.
Every test counts the fetches, and the crowds also count simultaneous ones.
Tests live here; the fixtures and helpers stay in test_runtime_base.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import collections
import concurrent.futures
import contextlib
import http.client
import http.server
import pathlib
import threading
import time
import zlib
from collections.abc import Callable, Iterator

from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, MemcachedServer, Nginx, RedisServer

_PL_PREFIX = "place-"
_PL_CROWD = 20
_PL_VALID = 2           # seconds, for the servers named *-short
_PL_OPEN = 3            # seconds an open breaker waits before it probes
_PL_DENY = "deny 127.0.0.2;"
# Names with one crc32: a short checksum cannot tell these locations apart.
_PL_SAME_CRC = ("/l-nwhpvkrnq", "/l-eimxjzwkl")
_PL_SAME_CRC_URI = ("/out/nzrvmahsw", "/out/renipxmya")


class _PlBackend:
    """Answers "<tag><n>", n counting up, and records (site, path) of every
    fetch. A site is a server name of the test nginx."""

    def __init__(self, tag: str) -> None:
        self.hits: list[tuple[str, str]] = []
        self.status: dict[str, int] = {}
        self.now: collections.Counter[str] = collections.Counter()
        self.peak: collections.Counter[str] = collections.Counter()
        self.etag: set[str] = set()     # sites that get an ETag
        self.unchanged: collections.Counter[str] = collections.Counter()
        self.delay = 0.05
        self.lock = threading.Lock()
        self.observer: Callable[[str, str, int], None] | None = None
        backend = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:
                site = (self.headers.get("Host") or "").split(":")[0]
                with backend.lock:
                    backend.hits.append((site, self.path))
                    sequence = len(backend.hits)
                    body = f"{tag}{sequence}".encode("ascii")
                    backend.now[site] += 1
                    backend.peak[site] = max(backend.peak[site],
                                             backend.now[site])
                    if backend.observer is not None:
                        backend.observer(site, "start", sequence)
                time.sleep(backend.delay)
                tagged = site in backend.etag
                same = tagged and self.headers.get("If-None-Match") == '"t"'
                with backend.lock:
                    backend.now[site] -= 1
                    backend.unchanged[site] += same
                    if backend.observer is not None:
                        backend.observer(site, "end", sequence)
                self.send_response(304 if same
                                   else backend.status.get(site, 200))
                if tagged:
                    self.send_header("ETag", '"t"')
                if not same:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not same and self.command != "HEAD":
                    self.wfile.write(body)

            do_HEAD = do_GET

        class Server(http.server.ThreadingHTTPServer):
            request_queue_size = 128
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def trace(self, site: str, event: str) -> None:
        if self.observer is not None:
            with self.lock:
                if self.observer is not None:
                    self.observer(site, event, 0)

    def count(self, site: str) -> int:
        return sum(1 for host, _ in list(self.hits) if host == site)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _PlNode:
    """nginx with a page backend A, an error page backend B and a mirror M."""

    def __init__(self, node: Nginx) -> None:
        self.node = node
        self.a = _PlBackend("A")
        self.b = _PlBackend("B")
        self.mirror = _PlBackend("M")
        self.renamed = "@old"

    def get(self, site: str, path: str, allowed: bool = True,
            method: str = "GET", to: str = "127.0.0.1",
            **headers: str) -> tuple[int, str, str | None]:
        """(status, body, x-cache). A visitor from 127.0.0.2 is refused by
        the access rule of the location that makes the page."""
        conn = http.client.HTTPConnection(
            to, self.node.port, timeout=30,
            source_address=("127.0.0.1" if allowed else "127.0.0.2", 0))
        try:
            conn.request(method, path, headers={"Host": site.strip()} | {
                name.replace("_", "-"): text for name, text in headers.items()})
            reply = conn.getresponse()
            return (reply.status, reply.read().decode("ascii", "replace"),
                    reply.getheader("X-Cache"))
        finally:
            conn.close()

    def refused(self, site: str, path: str, where: str) -> None:
        for method in ("GET", "HEAD"):
            status, body, state = self.get(site, path, False, method)
            assert status == 403 and state is None \
                and body[:1] not in ("A", "B"), \
                f"{where}: refused visitor, {method}: {status} {state} {body!r}"

    def crowd(self, site: str, path: str, allowed: bool = True,
              want: int = 0, **headers: str) -> tuple[int, int, list]:
        """_PL_CROWD visitors at once. (fetches of A, of B, answers)
        A renewal runs on behind the answers: `want` is the number of fetches
        to wait for before the count."""
        barrier = threading.Barrier(_PL_CROWD)
        before = self.a.count(site), self.b.count(site)
        self.a.trace(site, "before-reset")
        self.a.peak[site] = self.b.peak[site] = 0
        self.a.trace(site, "after-reset")

        def one(_: int):
            barrier.wait()
            return self.get(site, path, allowed, **headers)

        with concurrent.futures.ThreadPoolExecutor(_PL_CROWD) as pool:
            answers = list(pool.map(one, range(_PL_CROWD)))
        self.a.trace(site, "clients-joined")
        deadline = time.monotonic() + 10
        while (self.a.count(site) + self.b.count(site) - sum(before) < want
               and time.monotonic() < deadline):
            time.sleep(0.02)
        time.sleep(0.3)         # for a fetch too many, and to store the page
        self.a.trace(site, "crowd-return")
        return (self.a.count(site) - before[0], self.b.count(site) - before[1],
                answers)

    def settled(self, site: str, path: str,
                allowed: bool = True) -> tuple[int, str, str | None]:
        """GET until the answer is a HIT, 10 s at most: a page renewed
        behind the answers may not be stored yet. Returns the last answer."""
        deadline = time.monotonic() + 10
        while True:
            got = self.get(site, path, allowed)
            if got[2] == "HIT" or time.monotonic() >= deadline:
                return got
            time.sleep(0.05)

    def close(self) -> None:
        for backend in (self.a, self.b, self.mirror):
            backend.close()


def _pl_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               pl: _PlNode, l2: str) -> str:
    load = f"load_module {module};\n" if module else ""
    a = f"proxy_pass http://127.0.0.1:{pl.a.port};"
    b = f"proxy_pass http://127.0.0.1:{pl.b.port};"
    deny_a, deny_b = f"{_PL_DENY} {a}", f"{_PL_DENY} {b}"
    front = ("location / { try_files $uri $uri/ /index.php$is_args$args; } "
             f"location ~ \\.php$ {{ {deny_a} }}")
    named = f"location / {{ try_files /none @app; }} location @app {{ {deny_a} }}"

    def error(rule: str, target: str) -> str:
        return (f"location / {{ proxy_intercept_errors on; error_page {rule}; "
                f"{a} }} location {target} {{ {deny_b} }}")

    mirror = (f"mirror /mirror; location = /mirror {{ internal; "
              f"proxy_pass http://127.0.0.1:{pl.mirror.port}; }} ")
    short = f"cache_turbo_valid {_PL_VALID}s; cache_turbo_stale_mult 8;"
    dead = ("cache_turbo_valid 1s; cache_turbo_stale_mult 1; "
            "cache_turbo_keep_stale 60s; cache_turbo_breaker on; "
            "cache_turbo_use_stale error timeout http_503;")
    probe = (f"{short} cache_turbo_breaker on; cache_turbo_breaker_threshold 2; "
             f"cache_turbo_breaker_window 60s; "
             f"cache_turbo_breaker_open {_PL_OPEN}s;")
    shared_key = "cache_turbo_key $host$arg_k;"

    def pair(rule_at: str, open_at: str) -> str:
        """Two locations with one cache key. The first one has the rule."""
        return (f"{shared_key} location {rule_at} {{ {deny_a} }} "
                f"location {open_at} {{ {a} }}")

    sites = {
        "front": front,
        "named": named,
        "err-uri": error("404 = /e", "= /e"),
        "err-named": error("404 = @e", "@e"),
        # no "=": the page keeps the code 404
        "err-keep": "cache_turbo_valid 200 404 60s; "
                    + error("404 /e", "= /e"),
        # the rule is on the way from one backend to the other
        "between": f"location / {{ proxy_intercept_errors on; "
                   f"error_page 404 = /y; {a} }} "
                   f"location = /y {{ {_PL_DENY} try_files /none @b; }} "
                   f"location @b {{ {b} }}",
        "two": f"{shared_key} location /p1 {{ {a} }} "
               f"location /p2 {{ {deny_a} }}",
        "rename": f"location / {{ try_files /none {pl.renamed}; }} "
                  f"location {pl.renamed} {{ {deny_a} }}",
        "err-uri-short": short + error("404 = /e", "= /e"),
        "err-named-short": short + error("404 = @e", "@e"),
        "err-keep-short": f"cache_turbo_valid 200 404 {_PL_VALID}s; "
                          "cache_turbo_stale_mult 8; "
                          # a refresh that failed is tried again after this
                          "cache_turbo_lock_ttl 3s; "
                          + error("404 /e", "= /e"),
        "named-short": short + named,
        # page and login page: one key text, and the first visitor refreshes
        "refused-short": f"{short} cache_turbo_key $host$request_uri; "
                         "cache_turbo_beta 100000; "
                         f"location / {{ {_PL_DENY} error_page 403 = @login; "
                         f"{a} }} location @login {{ {b} }}",
        "break-short": f"{short} location /api {{ {_PL_DENY} "
                       f"rewrite ^/api/(.*)$ /other/$1 break; {a} }} "
                       f"location / {{ {a} }}",
        "front-dead": f"cache_turbo pld1; {dead} {front}",
        "plain-dead": f"cache_turbo pld2; {dead} location / {{ {a} }}",
        # Two zones: the breaker of the first backend is not the one of the
        # error page backend. They share the page through Redis.
        # the first peer of plretry is dead, so each fetch is one retry
        "err-retry": f"{probe.replace('threshold 2;', 'threshold 4;')} "
                     "location = /_adm { cache_turbo_admin pld5; } "
                     "location / { cache_turbo pld5; "
                     "cache_turbo_breaker_count_retries on; "
                     "proxy_intercept_errors on; error_page 404 503 = /e; "
                     "proxy_pass http://plretry; } "
                     f"location = /e {{ cache_turbo pld4; {b} }}",
        # two upstreams with one retry each; the second in the same zone as
        # the first (err-one) or in its own (err-two)
        **{name: f"{probe.replace('threshold 2;', 'threshold 4;')} "
                 "cache_turbo_breaker_count_retries on; "
                 # the redirected request fetches B itself, not a subrequest
                 "cache_turbo_background_update off; "
                 f"location = /_adm {{ cache_turbo_admin {first}; }} "
                 f"location = /_adm2 {{ cache_turbo_admin {second}; }} "
                 f"location / {{ cache_turbo {first}; "
                 "proxy_intercept_errors on; error_page 404 503 = /e; "
                 "proxy_pass http://plretry; } "
                 f"location = /e {{ cache_turbo {second}; "
                 "proxy_pass http://plretryb; }"
           for name, first, second in (("err-one", "pld6", "pld6"),
                                       ("err-two", "pld7", "pld8"))},
        "err-probe": f"{probe} location / {{ cache_turbo pld3; "
                     "proxy_intercept_errors on; error_page 404 503 = /e; "
                     f"{a} }} location = /e {{ cache_turbo pld4; {b} }}",
        # error pages that the location /e keeps from some or all visitors
        "err-bypass": "cache_turbo_breaker on; " + error("404 = /e", "= /e")
                      .replace(_PL_DENY, "cache_turbo_bypass_stale_uri /e;"),
        "err-auth": "cache_turbo_serve_authorized on; "
                    + error("404 = /e", "= /e"),
        "err-head": "cache_turbo_store_head on; " + error("404 = /e", "= /e"),
        "same-crc": pair(*_PL_SAME_CRC),
        "same-crc-uri": f"{shared_key} location /in/ {{ try_files /none "
                        f"/out/$arg_u; }} location /out/ {{ {a} }} "
                        f"location {_PL_SAME_CRC_URI[0]} {{ {deny_a} }}",
        "exact": pair("/same", "= /same"),
        "regex-case": pair(r"~* \.do$", r"~ \.do$").replace(
            f"location ~* \\.do$ {{ {deny_a} }} location ~ \\.do$ {{ {a} }}",
            f"location ~ \\.do$ {{ {a} }} location ~* \\.do$ {{ {deny_a} }}"),
        "nested": rf"{shared_key} location /n1/ {{ location ~ \.do$ "
                  rf"{{ {deny_a} }} }} "
                  rf"location /n2/ {{ location ~ \.do$ {{ {a} }} }}",
        "srv-rule": f"cache_turbo_key srv$arg_k; location / {{ {deny_a} }}",
        "srv-open": f"cache_turbo_key srv$arg_k; location / {{ {a} }}",
        "twin": f"{shared_key} location / {{ {deny_a} }}",
        "twin ": f"{shared_key} location / {{ {a} }}",
        "head-named": f"{shared_key} cache_turbo_store_head on; "
                      f"location /p1 {{ {b} }} {named}",
        "head-break": f"{shared_key} cache_turbo_store_head on; "
                      f"location /p1 {{ {b} }} location /api {{ "
                      f"rewrite ^/api/(.*)$ /other/$1 break; {a} }}",
        "only": f"{shared_key} location /p1 {{ {a} }} location /s/ {{ }} "
                "location /t/ { try_files $uri =404; }",
        "front-mirror": mirror + front,
        "err-mirror": mirror + error("404 = /e", "= /e"),
    }
    servers = ""
    for name, text in sites.items():
        zone = "" if "cache_turbo pld" in text else "cache_turbo pl; "
        valid = "" if "cache_turbo_valid" in text else "cache_turbo_valid 60s; "
        node_l2 = l2.replace(_PL_LOCK_TTL, "") \
            if "cache_turbo_lock_ttl" in text else l2
        # "twin " is a second server with the same name, on another address
        addr = "127.0.0.3" if name.endswith(" ") else "127.0.0.1"
        servers += (f"    server {{\n        listen {addr}:{port};\n"
                    f"        server_name {name};\n        root {root}/w;\n"
                    f"        index index.php;\n"
                    f"        proxy_set_header Host $host;\n        {node_l2}\n"
                    f"        {zone}{valid}{text}\n    }}\n")
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 512; }}

http {{
    access_log off;
    cache_turbo_zone name=pl 4m;
    cache_turbo_zone name=pld1 1m;     # their breakers are tripped on purpose
    cache_turbo_zone name=pld2 1m;
    cache_turbo_zone name=pld3 1m;
    cache_turbo_zone name=pld4 1m;
    cache_turbo_zone name=pld5 1m;
    cache_turbo_zone name=pld6 1m;
    cache_turbo_zone name=pld7 1m;
    cache_turbo_zone name=pld8 1m;

    upstream plretry {{
        server 127.0.0.1:1 max_fails=0;
        server 127.0.0.1:{pl.a.port} backup;
    }}
    upstream plretryb {{
        server 127.0.0.1:1 max_fails=0;
        server 127.0.0.1:{pl.b.port} backup;
    }}

{servers}}}
"""


@contextlib.contextmanager
def _pl_node(ng: Nginx, l2: str = "") -> Iterator[_PlNode]:
    """One-worker nginx with its own backends. It borrows the fault_alloc port:
    the node lives only inside its own test."""
    root = ng.root.parent / "place"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)
    pl = _PlNode(node)
    for site in ("err-uri", "err-named", "err-keep", "between",
                 "err-uri-short", "err-named-short", "err-keep-short",
                 "err-mirror", "err-probe", "err-bypass", "err-auth",
                 "err-head", "err-retry", "err-one", "err-two"):
        pl.a.status[site] = 404

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        for name in ("conf", "logs", "w"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "w" / "index.php").write_text("SOURCE", encoding="ascii")
        for name in ("s", "t"):
            (root / "w" / name).mkdir(exist_ok=True)
            (root / "w" / name / "f").write_text("FILE", encoding="ascii")
        (root / "conf" / "nginx.conf").write_text(
            _pl_config(root, node.port, node.module, pl, l2),
            encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield pl
        node.stop()
        node.assert_clean_logs()
    finally:
        try:
            node.stop()
        finally:
            pl.close()


# The Redis lock of a stored page runs out by itself, before the page is due
# again (_PL_VALID + 1.2). The claim in shared memory has the same length and
# counts whole seconds: 1s could end in the middle of a crowd, 3s lasts at
# least 2s. Memcached has no such lock and keeps the default.
_PL_LOCK = 3            # seconds
_PL_LOCK_TTL = f"cache_turbo_lock_ttl {_PL_LOCK}s;"


def _pl_redis(redis: RedisServer) -> str:
    redis.cli("FLUSHALL")
    return (f"cache_turbo_redis 127.0.0.1:{redis.port} "
            f"prefix={_PL_PREFIX} timeout=1s; {_PL_LOCK_TTL}")


def _pl_memcached(mc: MemcachedServer) -> str:
    mc.command(b"flush_all\r\n")
    return (f"cache_turbo_memcached 127.0.0.1:{mc.port} "
            f"prefix={_PL_PREFIX} timeout=1s;")


# site, path, status, fetches of A and of B for one page
_PL_FORMS = (("front", "/a/1", 200, 1, 0),
             ("front", "/", 200, 1, 0),         # through index
             ("named", "/a/1", 200, 1, 0),
             ("err-uri", "/a/1", 200, 1, 1),
             ("err-named", "/a/1", 200, 1, 1),
             ("err-keep", "/a/1", 404, 1, 1))


def _pl_refused(ng: Nginx, l2: str = "") -> None:
    """A visitor whom the rule of the page's own location refuses gets no page,
    and allowed visitors still get theirs from the cache. With an L2 the node
    starts again first, so that the page can only come from there."""
    with _pl_node(ng, l2) as pl:
        for site, path, status, _, _ in _PL_FORMS:
            first = pl.get(site, path)
            assert first[0] == status and first[2] != "HIT", (site, path, first)
            assert pl.get(site, path) == (status, first[1], "HIT"), (site, path)
        way = pl.get("between", "/x")
        assert way[0] == 200 and way[1].startswith("B"), way

        if l2:
            pl.node.stop()
            time.sleep(_PL_LOCK + 0.2)     # the Redis locks are gone
            pl.node.start()

        fetched = {s: (pl.a.count(s), pl.b.count(s)) for s, *_ in _PL_FORMS}
        for site, path, status, _, _ in _PL_FORMS:
            pl.refused(site, path, f"{site} {path}")
            got = pl.get(site, path)
            assert got[0] == status and got[2] == "HIT", \
                f"{site} {path}: allowed visitor after it: {got}"
        for site, before in fetched.items():
            pages = [f for f in _PL_FORMS if f[0] == site]
            want = sum(f[3] for f in pages), sum(f[4] for f in pages)
            assert before == want, f"{site}: fetches {before}, expected {want}"
            after = pl.a.count(site), pl.b.count(site)
            assert after == before, f"{site}: cached pages cost {after}"

        # Only the first backend can tell which visitors come to this rule.
        pl.refused("between", "/x", "between")
        assert pl.get("between", "/x")[:2] == way[:2]
        assert pl.b.count("between") == 1, pl.b.hits


def test_place_refused_l1(ng: Nginx) -> None:
    _pl_refused(ng)


def test_place_refused_redis(ng: Nginx, redis: RedisServer) -> None:
    _pl_refused(ng, _pl_redis(redis))


def test_place_refused_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    _pl_refused(ng, _pl_memcached(mc))


def _pl_one_fetch(ng: Nginx, l2: str = "") -> None:
    """The page in the cache was made at another place, so it has to be fetched
    again. A crowd asks for it: one fetch, everybody gets the page."""
    with _pl_node(ng, l2) as pl:
        def crowd(site: str, path: str, where: str) -> None:
            fetches, _, answers = pl.crowd(site, path)
            print(f"{where}: {fetches} fetches, "
                  f"{pl.a.peak[site]} at the same time")
            assert {a[0] for a in answers} == {200}, answers
            assert fetches == 1, f"{where}: {fetches} fetches for one page"
            assert len({a[1] for a in answers}) == 1, answers

        for key in (1, 2):
            assert pl.get("two", f"/p1?k={key}")[0] == 200
        if not ng.single_process:
            assert pl.get("rename", "/r")[0] == 200
            assert pl.get("rename", "/r")[2] == "HIT"
        if "redis" in l2:       # its locks must be gone
            time.sleep(_PL_LOCK + 0.2)
        pl.refused("two", "/p2?k=1", "two")
        crowd("two", "/p2?k=1", "two locations, one key")

        if l2:
            # The page comes out of L2, once for each visitor, and the fetch
            # takes so long that those who wait ask L2 again.
            pl.node.stop()
            pl.node.start()
            pl.a.delay = 0.3
            crowd("two", "/p2?k=2", "two locations, page in L2 only")
            pl.a.delay = 0.05

        if ng.single_process:   # no master process, no reload
            return
        pl.renamed = "@new"
        pl.node.reload()
        pl.refused("rename", "/r", "after the reload")
        crowd("rename", "/r", "renamed location")


def test_place_one_fetch_l1(ng: Nginx) -> None:
    _pl_one_fetch(ng)


def test_place_one_fetch_redis(ng: Nginx, redis: RedisServer) -> None:
    _pl_one_fetch(ng, _pl_redis(redis))


def test_place_one_fetch_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    _pl_one_fetch(ng, _pl_memcached(mc))


# site, the path with the access rule, the path without; then the address and the
# site of the second one, if they differ
_PL_PAIRS = (
    ("same-crc", *_PL_SAME_CRC),
    ("same-crc-uri", *(f"/in/x?u={uri[5:]}" for uri in _PL_SAME_CRC_URI)),
    ("exact", "/same/x", "/same"),
    ("regex-case", "/x.DO", "/x.do"),
    ("nested", "/n1/x.do", "/n2/x.do"),
    ("srv-rule", "/x", "/x", "127.0.0.1", "srv-open"),
    ("twin", "/x", "/x", "127.0.0.3"),
)


def test_place_look_alikes(ng: Nginx) -> None:
    """Two locations with one cache key that are easy to take for one place: the
    same name, or names with the same checksum. One has an access rule. A visitor
    whom it refuses does not get its page at the other one either."""
    assert all(zlib.crc32(x.encode()) == zlib.crc32(y.encode())
               for x, y in (_PL_SAME_CRC, _PL_SAME_CRC_URI)), "control"
    with _pl_node(ng) as pl:
        wrong = []
        for site, rule, free, *where in _PL_PAIRS:
            to = where[0] if where else "127.0.0.1"
            other = where[1] if len(where) > 1 else site
            mark = "&k=" if "?" in rule else "?k="
            rule, free = f"{rule}{mark}{site}", f"{free}{mark}{site}"
            page = pl.get(site, rule)
            assert page[0] == 200 and page[1].startswith("A"), (site, page)
            assert pl.get(site, rule) == (200, page[1], "HIT"), site
            pl.refused(site, rule, site)
            got = pl.get(other, free, False, to=to)
            assert got[0] == 200, (site, got)
            if got[1] == page[1]:
                wrong.append(site)
                continue
            assert pl.get(other, free, False, to=to) == (200, got[1], "HIT"), \
                f"{site}: the page is kept"
            pl.refused(site, rule, f"{site}, page of the other one cached")
            if not ng.single_process:
                pl.node.reload()
                assert pl.get(other, free, False, to=to) \
                    == (200, got[1], "HIT"), f"{site}: a reload lost the page"
        assert not wrong, f"page behind an access rule served by: {wrong}"


def test_place_head_store(ng: Nginx) -> None:
    """cache_turbo_store_head where the page in the cache is one of another
    place: the page fetched for the first HEAD request answers the next ones."""
    with _pl_node(ng) as pl:
        for site, path in (("head-named", "/a/1"), ("head-break", "/api/1")):
            assert pl.get(site, "/p1?k=1")[0] == 200, site
            assert pl.get(site, "/p1?k=1")[2] == "HIT", site
            first = pl.get(site, f"{path}?k=1", method="HEAD")
            assert first[0] == 200 and first[2] != "HIT", (site, first)
            deadline = time.monotonic() + 10
            while pl.a.count(site) < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.3)
            states = [pl.get(site, f"{path}?k=1", method="HEAD")[2]
                      for _ in range(3)]
            time.sleep(0.3)
            assert states == ["HIT"] * 3 and pl.a.count(site) == 2, \
                f"{site}: {states}, {pl.a.count(site)} fetches"


def test_place_only_if_cached(ng: Nginx) -> None:
    """A visitor who asks for a cached page only gets 504 when the cache has
    none for this place, also where nginx would send a file. A page that an
    index redirect leads to is still found."""
    only = {"Cache_Control": "only-if-cached"}
    with _pl_node(ng) as pl:
        for path in ("/s/f", "/t/f"):
            for method in ("GET", "HEAD"):
                got = pl.get("only", f"{path}?k=none", method=method, **only)
                assert got[0] == 504, f"control: nothing cached: {path} {got}"
        assert pl.get("only", "/p1?k=1")[0] == 200
        assert pl.get("only", "/p1?k=1", **only)[2] == "HIT"
        codes = {(path, method): pl.get("only", f"{path}?k=1", method=method,
                                        **only)[0]
                 for path in ("/s/f", "/t/f") for method in ("GET", "HEAD")}
        assert set(codes.values()) == {504}, f"page of another place: {codes}"
        assert pl.get("only", "/s/f?k=1")[:2] == (200, "FILE")
        assert pl.a.count("only") == 1, pl.a.hits

        page = pl.get("front", "/")
        assert page[0] == 200, page
        assert pl.get("front", "/", **only) == (200, page[1], "HIT")


def _pl_stale_error_page(ng: Nginx, l2: str = "") -> None:
    """A stale error page: one visitor asks the first backend and renews the
    page, the others get the stale one. When the first backend works again, its
    page takes over."""
    with _pl_node(ng, l2) as pl:
        for site in ("err-uri-short", "err-named-short"):
            last = pl.get(site, "/a/1")
            for turn in (1, 2):
                time.sleep(_PL_VALID + 1.2)
                fetches, renewed, answers = pl.crowd(site, "/a/1", want=2)
                where = f"{site}, renewal {turn}"
                assert {a[0] for a in answers} == {200}, (where, answers)
                assert (fetches, renewed) == (1, 1), \
                    f"{where}: {fetches} fetches of A, {renewed} of B"
                got = pl.settled(site, "/a/1")
                assert got[0] == 200 and got[1] != last[1], (where, got)
                last = got

            pl.a.status[site] = 200
            time.sleep(_PL_VALID + 1.2)
            pl.get(site, "/a/1")
            got = pl.settled(site, "/a/1")
            assert got[1].startswith("A"), \
                f"{site}: the first backend works again: {got}"


def test_place_stale_error_page_l1(ng: Nginx) -> None:
    _pl_stale_error_page(ng)


def test_place_stale_error_page_redis(ng: Nginx, redis: RedisServer) -> None:
    _pl_stale_error_page(ng, _pl_redis(redis))


def test_place_renewed_error_page_keeps_its_code(ng: Nginx) -> None:
    """An error page that goes out with the code of the error is renewed with
    that code, so the next visitors find it without a request to a backend. A
    failure or a "not modified" of the error page backend is not a page."""
    with _pl_node(ng) as pl:
        site, path = "err-keep-short", "/a/1"
        pl.b.etag.add(site)
        first = pl.get(site, path)
        assert first[0] == 404 and first[1].startswith("B"), first

        def renew(where: str,
                  stored: bool = True) -> tuple[int, str, str | None]:
            time.sleep(_PL_VALID + 1.2)
            fetches, asked, answers = pl.crowd(site, path, want=2)
            assert {a[0] for a in answers} == {404}, (where, answers)
            assert (fetches, asked) == (1, 1), \
                f"{where}: {fetches} fetches of A, {asked} of B"
            return (pl.settled if stored else pl.get)(site, path)

        got = renew("not modified")
        assert pl.b.unchanged[site] == 1, "control: no conditional refresh"
        assert got == (404, first[1], "HIT"), ("not modified", got)

        pl.b.status[site] = 503
        pl.b.etag.clear()
        got = renew("error backend fails", stored=False)
        assert got[:2] == (404, first[1]), ("error backend fails", got)

        pl.b.status[site] = 200
        got = renew("new page")
        assert got[0] == 404 and got[2] == "HIT" and got[1] != first[1], got
        before = pl.a.count(site), pl.b.count(site)
        pl.refused(site, path, "renewed page")
        *fetches, answers = pl.crowd(site, path)
        # On a slow host the page is stale by now, and one visitor renews it.
        aged = any(a[2] == "STALE" for a in answers)
        cost = (pl.a.count(site) - before[0], pl.b.count(site) - before[1])
        assert max(cost) <= aged and max(fetches) <= aged, \
            f"a fresh page cost {cost} fetches"


def test_place_refresh_in_own_location(ng: Nginx) -> None:
    """The background refresh of a page from a named location, or from one that
    rewrites the URI, runs in that location: one fetch, and the next visitor
    gets the new page."""
    with _pl_node(ng) as pl:
        for site, path, asked in (("named-short", "/a/1", "/a/1"),
                                  ("break-short", "/api/1", "/other/1")):
            first = pl.get(site, path)
            assert first[0] == 200, (site, first)
            time.sleep(_PL_VALID + 0.2)
            deadline = time.monotonic() + 12.0      # the stale window is 16s
            while pl.a.count(site) == 1:
                assert time.monotonic() < deadline, f"{site}: no refresh"
                pl.get(site, path)      # a dice throw decides who refreshes
                time.sleep(0.02)
            status, body, state = pl.settled(site, path)
            assert (status, state) == (200, "HIT") and body != first[1], \
                f"{site}: after the refresh: {status} {state} {body!r}"
            paths = [p for host, p in pl.a.hits if host == site]
            assert paths == [asked] * 2, f"{site}: {paths}"
            # Whatever its age by now: these may start the next refresh.
            for _ in range(4):
                got = pl.get(site, path)
                assert got[:2] == (200, body), f"{site}: {got}"


def test_place_refused_named_refresh(ng: Nginx) -> None:
    """A refused visitor gets the page of the named location error_page leads
    to. When that page is stale, a crowd of refused visitors costs one fetch,
    made in that location, and the next one gets the new page. The page itself
    stays apart: allowed visitors get it, refused ones never."""
    with _pl_node(ng) as pl:
        site, path = "refused-short", "/a/1"
        page, login = pl.get(site, path), pl.get(site, path, False)
        assert page[0] == 200 and page[1].startswith("A"), page
        assert login[0] == 200 and login[1].startswith("B"), login
        assert pl.get(site, path) == (200, page[1], "HIT")
        assert pl.get(site, path, False) == (200, login[1], "HIT")
        assert (pl.a.count(site), pl.b.count(site)) == (1, 1), \
            (pl.a.hits, pl.b.hits)
        # The cache counts whole seconds and never refreshes in the first one.
        time.sleep(_PL_VALID + 1.2)

        # The login page first, then the page: neither renews the other.
        for allowed, old, want in ((False, login, (0, 1)), (True, page, (1, 0))):
            *fetches, answers = pl.crowd(site, path, allowed, want=1)
            who = "allowed" if allowed else "refused"
            assert {a[:2] for a in answers} <= {old[:2], (200, old[1][0] + "2")}, \
                f"{who}: {answers}"
            assert "STALE" in {a[2] for a in answers}, \
                f"control: {who}: nothing stale: {answers}"
            assert tuple(fetches) == want, f"{who}: fetches {fetches}"
            got = pl.settled(site, path, allowed)
            assert got == (200, old[1][0] + "2", "HIT"), \
                f"{who}: after the refresh: {got}"

        # The login page may be stale by now: count before this GET, which
        # then starts a refresh.
        fetched = pl.a.count(site), pl.b.count(site)
        assert pl.get(site, path, False)[:2] == (200, "B2")
        assert fetched == (2, 2), (pl.a.hits, pl.b.hits)


def test_place_dead_backend(ng: Nginx) -> None:
    """The breaker opens while a crowd waits for one fetch. Those who wait see
    that and take the stale page; they do not ask the dead backend in turn."""
    with _pl_node(ng) as pl:
        for site in ("front-dead", "plain-dead"):
            first = pl.get(site, "/a/1")
            assert first[0] == 200, (site, first)
            pl.a.status[site] = 503
        time.sleep(2.2)         # past the stale window
        for site in ("front-dead", "plain-dead"):
            for _ in range(3):
                assert pl.get(site, "/a/1")[0] == 200, site
            fetches, _, answers = pl.crowd(site, "/a/1")
            print(f"{site}: {fetches} fetches, "
                  f"{pl.a.peak[site]} at the same time")
            assert {a[0] for a in answers} == {200}, (site, answers)
            assert fetches <= 3, f"{site}: {fetches} fetches of a dead backend"


def _pl_open_breaker(pl: _PlNode, path: str,
                     site: str = "err-probe") -> None:
    """Site err-probe or one with retries: a cached error page for `path`, now stale, and an open
    breaker for the first backend. The cooldown starts now."""
    pl.a.status[site] = 404
    page = pl.get(site, path)
    assert page[0] == 200 and page[1].startswith("B"), page
    assert pl.get(site, path)[:2] == page[:2], "control: the page is cached"
    time.sleep(_PL_VALID + 0.2)
    pl.a.status[site] = 500
    for n in (1, 2):
        assert pl.get(site, f"/trip{path}/{n}")[0] == 500, n
    asked = pl.a.count(site)
    assert pl.get(site, f"/trip{path}/3")[0] == 503, "control: breaker open"
    got = pl.get(site, path)
    assert got[0] == 200 and got[1].startswith("B"), ("cooldown", got)
    assert pl.a.count(site) == asked, "asked during the cooldown"


def test_place_open_breaker_asks_again(ng: Nginx, redis: RedisServer) -> None:
    """The breaker of the first backend is open and its error page is stale.
    After the cooldown one visitor asks that backend, whatever the size of the
    crowd. It works again, so its page takes over."""
    site = "err-probe"
    with _pl_node(ng, _pl_redis(redis)) as pl:
        for path, crowd in (("/a/1", False), ("/a/2", True)):
            _pl_open_breaker(pl, path)
            pl.a.status[site] = 200
            time.sleep(_PL_OPEN + 0.2)
            before = pl.a.count(site)
            if crowd:
                answers = pl.crowd(site, path, want=1)[2]
                assert {a[0] for a in answers} == {200}, answers
            else:
                got = pl.get(site, path)
                assert got[0] == 200 and got[1].startswith("A"), got
                time.sleep(0.3)
            fetches = pl.a.count(site) - before
            assert fetches == 1, f"crowd={crowd}: {fetches} fetches of A"
            got = pl.settled(site, path)
            assert got[1].startswith("A") and got[2] == "HIT", (crowd, got)
            assert pl.a.count(site) - before == 1, crowd


def test_place_probe_outcome_counts(ng: Nginx, redis: RedisServer) -> None:
    """An error page takes the place of the answer to the breaker's probe. The
    breaker still learns the answer: 404 closes it, so other pages reach the
    backend at once; 503 starts a new cooldown, and not a longer wait."""
    site = "err-probe"
    with _pl_node(ng, _pl_redis(redis)) as pl:
        for path, code in (("/a/1", 404), ("/a/2", 503)):
            _pl_open_breaker(pl, path)
            pl.a.status[site] = code
            time.sleep(_PL_OPEN + 0.2)
            before = pl.a.count(site)
            got = pl.get(site, path)
            assert got[0] == 200 and got[1].startswith("B"), (code, got)
            assert pl.a.count(site) - before == 1, f"{code}: no probe"

            pl.a.status[site] = 200
            other = f"/other{path}"
            if code == 503:
                assert pl.get(site, other)[0] == 503, "a failed probe"
                assert pl.a.count(site) - before == 1, "asked too early"
                time.sleep(_PL_OPEN + 0.2)
            got = pl.get(site, other)
            assert got[0] == 200 and got[1].startswith("A"), \
                f"probe answered {code}, then another page: {got}"
            assert pl.a.count(site) - before == 2, code


def test_place_probe_counts_retries(ng: Nginx, redis: RedisServer) -> None:
    """cache_turbo_breaker_count_retries: the probe's first peer is dead and an
    error page takes the answer of the second one. The dead peer counts as a
    failure too, and the breaker still learns the last answer."""
    site = "err-retry"

    def failures() -> int:
        return json.loads(pl.get(site, "/_adm")[1])["origin_failures"]

    with _pl_node(ng, _pl_redis(redis)) as pl:
        for path, code, want in (("/a/1", 404, 1), ("/a/2", 503, 2)):
            _pl_open_breaker(pl, path, site)
            pl.a.status[site] = code
            time.sleep(_PL_OPEN + 0.2)
            before, counted = pl.a.count(site), failures()
            got = pl.get(site, path)
            assert got[0] == 200 and got[1].startswith("B"), (code, got)
            assert pl.a.count(site) - before == 1, f"{code}: no probe"
            assert failures() - counted == want, \
                f"{code}: {failures() - counted} failures, expected {want}"

            pl.a.status[site] = 200
            other = f"/other{path}"
            if code == 503:
                assert pl.get(site, other)[0] == 503, "a failed probe"
                assert pl.a.count(site) - before == 1, "asked too early"
                time.sleep(_PL_OPEN + 0.2)
            got = pl.get(site, other)
            assert got[0] == 200 and got[1].startswith("A"), \
                f"probe answered {code}, then another page: {got}"
            assert pl.a.count(site) - before == 2, code


def test_place_probe_retries_per_upstream(ng: Nginx, redis: RedisServer) -> None:
    """cache_turbo_breaker_count_retries: both backends of a redirected probe
    have a dead first peer. Each failed attempt counts once, in the zone of
    its own backend. A stale error page is cached, so the outcome of the
    first backend is reported and the redirected request asks the second."""
    with _pl_node(ng, _pl_redis(redis)) as pl:
        def failures(site: str, admin: str) -> int:
            return json.loads(pl.get(site, admin)[1])["origin_failures"]

        for site, path, code, want_a in (("err-one", "/a/1", 404, 1),
                                         ("err-two", "/a/1", 404, 1),
                                         ("err-two", "/a/2", 503, 2)):
            _pl_open_breaker(pl, path, site)
            time.sleep(_PL_OPEN + 0.2)
            pl.a.status[site] = code
            before = pl.a.count(site), pl.b.count(site)
            counted = failures(site, "/_adm"), failures(site, "/_adm2")
            got = pl.get(site, path)
            assert got[0] == 200 and got[1].startswith("B"), (site, code, got)
            grew = (failures(site, "/_adm") - counted[0],
                    failures(site, "/_adm2") - counted[1])
            asked = (pl.a.count(site) - before[0],
                     pl.b.count(site) - before[1])
            assert asked == (1, 1), (site, code, got, asked, grew)
            # one zone: both admin locations read it
            want = (2, 2) if site == "err-one" else (want_a, 1)
            assert grew == want, \
                f"{site} {code}: {grew} failures, expected {want}"


def test_place_error_page_for_breaker_only(ng: Nginx) -> None:
    """cache_turbo_bypass_stale_uri: the error page is kept for an open breaker
    only. While the first backend works, its own answer counts."""
    site = "err-bypass"
    with _pl_node(ng) as pl:
        for path in ("/a/1", "/a/2"):
            got = pl.get(site, path)
            assert got[0] == 200 and got[1].startswith("B"), got
        pl.a.status[site] = 200
        before = pl.a.count(site), pl.b.count(site)
        got = pl.get(site, "/a/1")
        assert got[0] == 200 and got[1].startswith("A"), got
        assert pl.get(site, "/a/1") == (200, got[1], "HIT")
        assert (pl.a.count(site), pl.b.count(site)) \
            == (before[0] + 1, before[1])
        fetches, asked, answers = pl.crowd(site, "/a/2", want=1)
        assert {a[0] for a in answers} == {200}, answers
        assert (fetches, asked) == (1, 0), \
            f"{fetches} fetches of A, {asked} of B"


def test_place_error_page_authorized(ng: Nginx) -> None:
    """An error page that may not go to a visitor with a login: he gets the
    answer of the first backend. The others still get the page."""
    site, path = "err-auth", "/a/1"
    login = {"Authorization": "Basic eDp5"}
    with _pl_node(ng) as pl:
        page = pl.get(site, path)
        assert page[0] == 200 and page[1].startswith("B"), page
        pl.a.status[site] = 200
        before = pl.a.count(site), pl.b.count(site)
        got = pl.get(site, path, **login)
        assert got[0] == 200 and got[1].startswith("A"), got
        assert (pl.a.count(site), pl.b.count(site)) \
            == (before[0] + 1, before[1])
        assert pl.get(site, path) == (200, page[1], "HIT")


def test_place_error_page_authorized_crowd(ng: Nginx) -> None:
    """A crowd of visitors with a login, on a path with a cached error page
    that may not go to them, asks the first backend no more often than on a
    path with nothing cached."""
    site = "err-auth"
    login = {"Authorization": "Basic eDp5"}
    with _pl_node(ng) as pl:
        page = pl.get(site, "/a/1")
        assert page[0] == 200 and page[1].startswith("B"), page
        assert pl.get(site, "/a/1") == (200, page[1], "HIT"), "control"
        pl.a.status[site] = 200
        counts = {}
        for path in ("/b/1", "/a/1"):
            fetches, asked, answers = pl.crowd(site, path, want=_PL_CROWD,
                                               **login)
            assert {(a[0], a[1][:1]) for a in answers} == {(200, "A")}, answers
            assert asked == 0, f"{path}: {asked} fetches of B"
            counts[path] = fetches
        assert 1 <= counts["/a/1"] <= counts["/b/1"], counts


def test_place_error_page_from_head(ng: Nginx) -> None:
    """cache_turbo_store_head: an error page fetched for a HEAD request answers
    HEAD requests. A GET request asks the first backend."""
    site, path = "err-head", "/a/1"
    with _pl_node(ng) as pl:
        assert pl.get(site, path, method="HEAD")[0] == 200
        time.sleep(0.5)         # the page is fetched behind the answer
        before = pl.a.count(site), pl.b.count(site)
        got = pl.get(site, path, method="HEAD")
        assert got[0] == 200 and got[2] == "HIT", ("control: HEAD page", got)
        assert (pl.a.count(site), pl.b.count(site)) == before
        pl.a.status[site] = 200
        fetches, asked, answers = pl.crowd(site, path, want=1)
        assert {a[1][:1] for a in answers} == {"A"}, answers
        assert (fetches, asked) == (1, 0), \
            f"{fetches} fetches of A, {asked} of B"


def test_place_hit_sends_no_mirror_request(ng: Nginx) -> None:
    with _pl_node(ng) as pl:
        for site in ("front-mirror", "err-mirror"):
            first = pl.get(site, "/a/1")
            assert first[0] == 200, (site, first)
            deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
            while not pl.mirror.count(site):    # control: a miss is mirrored
                assert time.monotonic() < deadline, f"{site}: no mirror request"
                time.sleep(0.02)
            time.sleep(0.3)
            mirrored = pl.mirror.count(site)
            assert pl.get(site, "/a/1") == (200, first[1], "HIT"), site
            fetches = pl.crowd(site, "/a/1")[:2]
            assert fetches == (0, 0), f"{site}: {fetches}"
            assert pl.mirror.count(site) == mirrored, \
                f"{site}: a hit was sent to the mirror"
