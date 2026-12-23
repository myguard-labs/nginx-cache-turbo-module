"""cache-turbo runtime tests: requests sent on by X-Accel-Redirect or, after a
refusal, by error_page.

The first kind of answer was given to one visitor, so it is never looked up or
stored. The second kind (a login page) has a cache key of its own.
Tests live here; the fixtures and helpers stay in test_runtime_base.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import http.client
import http.server
import itertools
import pathlib
import socket
import threading
import time
from typing import ClassVar

from abort_fixture import http2_style
from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, MemcachedServer, Nginx, RedisServer

from areas import hostile_http2 as h2
from areas.core import _FaultAlloc

_XA_PREFIX = "xaccel-"
_XA_LOCK_TIMEOUT = 5.0


class _XaBackend:
    """A backend that checks the cookie s=1 and then answers most paths with
    X-Accel-Redirect. Every request path is recorded."""

    TARGETS: ClassVar[dict[str, str]] = {
        "/f": "/files/x.txt",       # static file
        "/p": "/iproxy/x",          # internal proxy_pass
        "/n": "@named",             # named location
        "/byp": "/files/x.txt",
        "/off": "/iproxy/x",
        "/key": "/kfiles/x.txt",
        "/err": "/gone/x.txt",      # target ends in error_page
        "/mu": "/mufiles/x.txt",
        "/st": "/stfiles/x.txt",
        "/exa": "/files/x.txt",     # reached through error_page
    }

    def __init__(self) -> None:
        self.hits: list[str] = []
        self.down = False
        self.delay = 0.0
        backend = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def reply(self, status: int, body: str, **headers: str) -> None:
                data = body.encode("ascii")
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def do_GET(self) -> None:
                path = self.path
                backend.hits.append(path)
                backend.answer(self, path,
                               "s=1" in (self.headers.get("Cookie") or ""))

            do_HEAD = do_GET
            do_POST = do_GET

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def answer(self, request, path: str, ok: bool) -> None:
        """Answer one request; ok = it carries the login cookie."""
        if path.startswith("/raw"):
            return request.reply(200, "SECRET-proxied")
        if path.startswith("/page"):
            return request.reply(200, "plain page")
        if self.down:
            return request.reply(500, "down")
        if not ok:
            if path.startswith("/pub"):
                return request.reply(200, "public page")
            return request.reply(403, "no")
        time.sleep(self.delay)
        stem = "/" + path.split("/")[1].rstrip("0123456789")
        target = "/files/x.txt" if stem == "/pub" else self.TARGETS[stem]
        return request.reply(200, "", X_Accel_Redirect=target)

    def count(self, prefix: str) -> int:
        return sum(1 for path in self.hits if path.startswith(prefix))

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _xa_fault_location(faults: bool) -> str:
    if not faults:      # the directive exists only in a fault-injection build
        return ""
    return """
        location = /__fault_alloc {
            cache_turbo off;    # else its own report is cached
            cache_turbo_test_fault_alloc;
        }
"""


def _xa_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               backend: int, l2: str, faults: bool) -> str:
    load = f"load_module {module};\n" if module else ""
    fault = _xa_fault_location(faults)
    up = f"proxy_pass http://127.0.0.1:{backend};"
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 64; }}

http {{
    access_log off;
    cache_turbo_zone name=xa 4m;
    cache_turbo_zone name=xast 1m;     # its breaker is tripped on purpose

    server {{
        listen 127.0.0.1:{port};
        root {root}/w;
        cache_turbo xa;
        cache_turbo_valid 200 60s;
        cache_turbo_lock_timeout {_XA_LOCK_TIMEOUT * sanitizer_time_scale():.0f}s;
        {l2}
{fault}
        location / {{ {up} }}
        location /files/ {{ internal; alias {root}/w/; }}
        location /iproxy/ {{
            internal;
            proxy_pass http://127.0.0.1:{backend}/raw/;
        }}
        location @named {{ rewrite ^ /raw break; {up} }}

        location /byp {{ cache_turbo_bypass $cookie_s; {up} }}
        location /pub {{ cache_turbo_bypass $cookie_s; {up} }}
        location /off {{ cache_turbo off; {up} }}

        location /key {{ cache_turbo_key $request_uri; {up} }}
        location /kfiles/ {{
            internal;
            cache_turbo_key $request_uri;
            alias {root}/w/;
        }}

        location /err {{ {up} }}
        location /gone/ {{ internal; error_page 404 = /iproxy/x; }}

        location /mu {{ cache_turbo_min_uses 2; {up} }}
        location /mufiles/ {{
            internal;
            cache_turbo_min_uses 2;
            alias {root}/w/;
        }}

        location /st {{
            cache_turbo xast;
            cache_turbo_valid 200 1s;
            cache_turbo_breaker_threshold 1;
            {up}
        }}
        location /stfiles/ {{
            internal;
            cache_turbo xast;
            cache_turbo_valid 200 1s;
            cache_turbo_breaker_threshold 1;
            alias {root}/w/;
        }}

        location /try/ {{ try_files $uri /page-try; }}
        location /e404/ {{ error_page 404 = /page-404; }}
        location /exl/ {{ alias {root}/w/; error_page 404 = /exa1; }}
        location /ix/ {{ alias {root}/w/; index /page-index; }}
        location /page {{ {up} }}
    }}
}}
"""


@contextlib.contextmanager
def _xa_node(ng: Nginx, l2: str = "", config=_xa_config,
             backend_class: type[_XaBackend] = _XaBackend):
    """One-worker nginx plus its own backend. It borrows the fault_alloc port:
    such nodes live only inside their own test."""
    backend = backend_class()
    root = ng.root.parent / "xaccel"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        for name in ("conf", "logs", "w/ix"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "w" / "x.txt").write_text("SECRET-file", encoding="ascii")
        (root / "conf" / "nginx.conf").write_text(
            config(root, node.port, node.module, backend.port, l2,
                   ng.fault_injection), encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield node, backend
        node.stop()
        node.assert_clean_logs()
    finally:
        try:
            node.stop()
        finally:
            backend.close()


def _xa_get(port: int, path: str, cookie: bool = False):
    """(status, body, x-cache) of one GET, without or with the login cookie."""
    status, body, headers = fetch_raw(
        port, path, headers={"Cookie": "s=1"} if cookie else {})
    return status, body, headers.get("x-cache")


def _xa_allowed(port: int, path: str, secret: str, where: str) -> None:
    status, body, state = _xa_get(port, path, cookie=True)
    assert (status, body) == (200, secret) and state != "HIT", \
        f"{where}: visitor with the cookie: {status} {state} {body!r}"


def _xa_refused(port: int, path: str, where: str) -> None:
    status, body, state = _xa_get(port, path)
    assert status == 403 and "SECRET" not in body, \
        f"{where}: visitor without the cookie: {status} {state} {body!r}"


_XA_FORMS = (("/f1", "SECRET-file"), ("/p1", "SECRET-proxied"),
             ("/n1", "SECRET-proxied"))


def _xa_three_visitors(ng: Nginx, l2: str, l2_keys) -> None:
    """With, without and with the cookie. With an L2 the node is restarted
    between visitors, so only L2 could carry an answer over."""
    with _xa_node(ng, l2) as (node, backend):

        def restart() -> None:
            if l2_keys is not None:
                node.stop()
                time.sleep(1.1)     # past _XA_SHORT_LOCK
                node.start()

        for path, secret in _XA_FORMS:
            checks = backend.count(path)
            _xa_allowed(node.port, path, secret, path)
            restart()
            _xa_refused(node.port, path, path)
            restart()
            _xa_allowed(node.port, path, secret, path + " again")
            assert backend.count(path) == checks + 3, \
                f"{path}: the backend did not check every visitor"
        assert backend.count("/raw") == 4, backend.hits

        if l2_keys is None:
            return
        # Locks are released without waiting for the reply.
        deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
        while l2_keys():
            assert time.monotonic() < deadline, \
                f"left in L2: {l2_keys()!r}"
            time.sleep(0.02)
        # Control: the listing does see a stored page.
        assert _xa_get(node.port, "/page-l2")[0] == 200
        deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
        while not l2_keys():
            assert time.monotonic() < deadline, "a public page never reached L2"
            time.sleep(0.02)


# A refused visitor's 403 leaves the cross-node lock to expire, as any answer
# that is not stored does. The sequential tests let it expire between visitors.
_XA_SHORT_LOCK = " cache_turbo_lock_ttl 1s;"


def _xa_redis(redis: RedisServer) -> str:
    return (f"cache_turbo_redis 127.0.0.1:{redis.port} "
            f"prefix={_XA_PREFIX} timeout=1s;")


def _xa_memcached(mc: MemcachedServer) -> str:
    return (f"cache_turbo_memcached 127.0.0.1:{mc.port} "
            f"prefix={_XA_PREFIX} timeout=1s;")


def _xa_redis_keys(redis: RedisServer) -> str:
    return redis.cli("--scan", "--pattern", _XA_PREFIX + "*").strip()


def _xa_memcached_keys(mc: MemcachedServer) -> list[str]:
    with socket.create_connection(("127.0.0.1", mc.port), 5) as conn:
        conn.sendall(b"lru_crawler metadump all\r\n")
        with conn.makefile("rb") as stream:
            keys = []
            for line in stream:
                if line.strip() in (b"END", b""):
                    break
                if line.strip() == b"OK":       # some versions answer this first
                    continue
                assert line.startswith(b"key="), f"metadump: {line!r}"
                if line.startswith(b"key=" + _XA_PREFIX.encode()):
                    keys.append(line.split()[0].decode())
            return keys


def test_xaccel_l1_no_replay(ng: Nginx) -> None:
    """A file, a proxied answer and a named location reached by
    X-Accel-Redirect are not replayed to a visitor without the cookie."""
    _xa_three_visitors(ng, "", None)


def test_xaccel_redis_no_replay(ng: Nginx, redis: RedisServer) -> None:
    """Same with a Redis L2, which also gets no object."""
    redis.cli("FLUSHALL")
    _xa_three_visitors(
        ng, _xa_redis(redis) + _XA_SHORT_LOCK, lambda: _xa_redis_keys(redis))


def test_xaccel_memcached_no_replay(ng: Nginx, mc: MemcachedServer) -> None:
    """Same with a memcached L2."""
    mc.command(b"flush_all\r\n")
    _xa_three_visitors(
        ng, _xa_memcached(mc) + _XA_SHORT_LOCK, lambda: _xa_memcached_keys(mc))


def test_xaccel_other_first_passes(ng: Nginx) -> None:
    """The first pass bypasses the lookup, has the cache off, or uses a key
    with $request_uri; or the redirect target ends in error_page."""
    with _xa_node(ng) as (node, backend):
        for path, secret in (("/byp1", "SECRET-file"),
                             ("/key1", "SECRET-file"),
                             ("/err1", "SECRET-proxied")):
            _xa_allowed(node.port, path, secret, path)
            _xa_refused(node.port, path, path)
            _xa_allowed(node.port, path, secret, path + " again")
            assert backend.count(path) == 3, f"{path}: {backend.hits}"

        # Cache off in the first location: only the internal one could store.
        before = backend.count("/raw")
        _xa_allowed(node.port, "/off1", "SECRET-proxied", "/off1")
        _xa_allowed(node.port, "/off1", "SECRET-proxied", "/off1 again")
        assert backend.count("/raw") == before + 2, \
            f"/off1: the internal location answered from cache: {backend.hits}"


def test_xaccel_public_copy_not_served(ng: Nginx) -> None:
    """A public page cached under the URL does not replace the redirected
    answer of a visitor whose first pass bypassed the cache."""
    with _xa_node(ng) as (node, backend):
        assert _xa_get(node.port, "/pub1")[:2] == (200, "public page")
        assert _xa_get(node.port, "/pub1")[1:] == ("public page", "HIT")
        _xa_allowed(node.port, "/pub1", "SECRET-file", "/pub1")
        assert _xa_get(node.port, "/pub1")[1:] == ("public page", "HIT"), \
            "the redirected answer replaced the public page"
        assert backend.count("/pub1") == 2, backend.hits


def test_xaccel_other_internal_redirects_cached(ng: Nginx) -> None:
    """try_files, error_page and index redirects still cache."""
    with _xa_node(ng) as (node, backend):
        for path, page in (("/try/a", "/page-try"), ("/e404/a", "/page-404"),
                           ("/ix/", "/page-index")):
            first = _xa_get(node.port, path)
            second = _xa_get(node.port, path)
            assert first[1] == second[1] == "plain page" \
                and second[2] == "HIT", f"{path}: {first} {second}"
            assert backend.count(page) == 1, f"{path}: {backend.hits}"


def _xa_concurrent(ng: Nginx, l2: str) -> None:
    """Five visitors at once: each gets its own login check, and nobody waits
    out cache_turbo_lock_timeout on a claim that will never be filled."""
    with _xa_node(ng, l2) as (node, backend):
        backend.delay = 0.2

        def one(path: str):
            start = time.monotonic()
            conn = http.client.HTTPConnection("127.0.0.1", node.port,
                                              timeout=30)
            try:
                conn.request("GET", path, headers={"Cookie": "s=1"})
                reply = conn.getresponse()
                body = reply.read().decode()
                return reply.status, body, time.monotonic() - start
            finally:
                conn.close()

        for path, secret in _XA_FORMS:
            with concurrent.futures.ThreadPoolExecutor(5) as pool:
                answers = list(pool.map(one, [path] * 5))
            slowest = max(a[2] for a in answers)
            print(f"{path}: {backend.count(path)} login checks, "
                  f"slowest answer {slowest:.2f}s")
            assert all(a[:2] == (200, secret) for a in answers), answers
            assert backend.count(path) == 5, f"{path}: {backend.hits}"
            # Held claims cost a full lock_timeout; five checks in a row, 1s.
            assert slowest < _rf_prompt(), \
                f"{path}: a visitor waited {slowest:.2f}s"


def test_xaccel_concurrent_l1(ng: Nginx) -> None:
    _xa_concurrent(ng, "")


def test_xaccel_concurrent_redis(ng: Nginx, redis: RedisServer) -> None:
    redis.cli("FLUSHALL")
    _xa_concurrent(ng, _xa_redis(redis))


def test_xaccel_concurrent_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    mc.command(b"flush_all\r\n")
    _xa_concurrent(ng, _xa_memcached(mc))


def test_xaccel_after_error_page_redis_lock(ng: Nginx,
                                            redis: RedisServer) -> None:
    """The cross-node lock is taken for the first location, handed on by
    error_page and given back once the answer is an X-Accel-Redirect. Its TTL
    is a minute, so only a release can remove it in time. (memcached has no
    cross-node lock.)"""
    redis.cli("FLUSHALL")
    with _xa_node(ng, _xa_redis(redis)
                  + " cache_turbo_lock_ttl 60s;") as (node, backend):
        backend.delay = 1.0 * sanitizer_time_scale()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            visit = pool.submit(_xa_get, node.port, "/exl/a", True)
            held = False
            while not visit.done():
                held = held or bool(_xa_redis_keys(redis))
                time.sleep(0.02)
            status, body, state = visit.result()
        assert held, "control: the visit never took the cross-node lock"
        assert (status, body) == (200, "SECRET-file") and state != "HIT", \
            f"{status} {state} {body!r}"
        deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
        while _xa_redis_keys(redis):
            assert time.monotonic() < deadline, \
                f"left in L2: {_xa_redis_keys(redis)!r}"
            time.sleep(0.02)

        _xa_refused(node.port, "/exl/a", "/exl/a")
        assert backend.count("/exa1") == 2, backend.hits


def test_xaccel_min_uses_no_replay(ng: Nginx) -> None:
    """Past the min_uses threshold the redirected answer is still not kept."""
    with _xa_node(ng) as (node, backend):
        for visit in range(3):
            _xa_allowed(node.port, "/mu1", "SECRET-file", f"visit {visit}")
        _xa_refused(node.port, "/mu1", "/mu1")
        assert backend.count("/mu1") == 4, backend.hits


def test_xaccel_no_stale_replay(ng: Nginx) -> None:
    """With the backend failing, neither stale-if-error nor the open breaker
    has a redirected answer to replay."""
    with _xa_node(ng) as (node, backend):
        _xa_allowed(node.port, "/st1", "SECRET-file", "/st1")
        time.sleep(2.0)     # past fresh and stale: only an outage could serve
        backend.down = True
        for visit in ("backend failing", "breaker open"):
            for cookie in (False, True):
                status, body, state = _xa_get(node.port, "/st1", cookie)
                assert status >= 500 and "SECRET" not in body, \
                    f"{visit}: {status} {state} {body!r}"


def _xa_fail_first_cleanup_add(node: Nginx, function: str, visit) -> int:
    """Fail the first ngx_pool_cleanup_add() in `function` of access.c.
    visit(n) makes request n, each for a new URL; returns the n that hit it."""
    source = (pathlib.Path(__file__).resolve().parents[3]
              / "src/ngx_http_cache_turbo_access.c").read_text().splitlines()
    start = next(i for i, text in enumerate(source)
                 if text.startswith(f"{function}(ngx_http_request_t *r"))
    line = next(i + 1 for i in range(start, len(source))
                if "ngx_pool_cleanup_add(r->pool" in source[i])
    site = f"src/ngx_http_cache_turbo_access.c:{line}"

    fault = _FaultAlloc(node.port)
    for n in range(1, 60):
        fault.ctl(f"?n={n}")
        try:
            status, body = visit(n)[:2]
        except (http.client.RemoteDisconnected, ConnectionResetError):
            status, body = None, ""
        report = fault.ctl("?n=0")
        if report["fired"] == "1" and report["site"].endswith(site):
            assert (status, "SECRET" in body) == (500, False), \
                f"request {n}: {status} {body!r}"
            return n
    raise AssertionError(f"no request reached {site}")


def test_xaccel_mark_alloc_failure(ng: Nginx) -> None:
    """If the mark for later passes cannot be allocated the request ends in
    500 and nothing is stored."""
    with _xa_node(ng) as (node, _backend):
        n = _xa_fail_first_cleanup_add(
            node, "ngx_http_cache_turbo_after_xaccel",
            lambda n: _xa_get(node.port, f"/f{n}", cookie=True))
        _xa_refused(node.port, f"/f{n}", "after the failure")
        _xa_allowed(node.port, f"/f{n}", "SECRET-file", "after")


# ---- Refused visitors: error_page shows them a login page. ----

_RF_PAGE = "SECRET-page"
_RF_LOGIN = "login page"

# How a visitor is refused: (location text, status). The backend refuses under
# /b... by the missing cookie; the others are refused by nginx, by address
# (127.0.0.2) or by the missing cookie.
_RF_BY = {
    "b403": ("proxy_intercept_errors on;", 403),
    "b401": ("proxy_intercept_errors on;", 401),
    "deny": ("deny 127.0.0.2;", 403),
    "basic": ("satisfy any; allow 127.0.0.1; deny all;"
              + " auth_basic x; auth_basic_user_file pw;", 401),
    "ret": ('if ($cookie_s = "") { return 403; }', 403),
    "rec": ("recursive_error_pages on; deny 127.0.0.2;", 403),
}
_RF_BACKEND = ("b403", "b401")
_RF_NGINX = ("deny", "basic", "ret", "rec")
# What error_page does then: (its last arguments, login page is stored).
_RF_TO = {
    "eq": ("= /login", True),
    "ok": ("=200 /login", True),
    "nm": ("= @login", True),
    "keep": ("/login", False),      # still a 401 or 403, so not stored
    "keepv": ("/loginv", True),     # the same, stored on purpose
    "uri": ("= /loginu", True),     # key with $request_uri
}
# Two error pages in a row: the backend has no such page, error_page moves on to
# a location that refuses, and that location has a login page. "tf" refuses
# after the cache was asked, like a content handler that looks at the visitor.
_RF_CHAIN_BY = {
    **{by: _RF_BY[by] for by in _RF_NGINX},
    "tf": ("recursive_error_pages on; try_files /ok$cookie_s =403;", 403),
}
_RF_CHAIN = tuple(itertools.product(("uri", "nm"), _RF_CHAIN_BY, ("eq", "nm")))


class _RfBackend(_XaBackend):
    """Pages, a login page and a few errors. Every request is recorded; a
    request from the named location @slogin carries X-Login. An answer is done
    once nginx has read it and closed the connection."""

    def __init__(self) -> None:
        super().__init__()
        self.done: list[str] = []      # the body of each answer done

    def answer(self, request, path: str, ok: bool) -> None:
        reply = request.reply

        def answered(status: int, body: str) -> None:
            reply(status, body)
            request.wfile.flush()
            request.connection.settimeout(30)
            try:
                left = request.connection.recv(1)
            except ConnectionResetError:    # closed with our answer unread
                left = b""
            if left == b"":
                self.done.append(body)

        request.reply = answered
        time.sleep(self.delay)
        if path.startswith(("/login", "/slogin")) or request.headers.get("X-Login"):
            return request.reply(200, _RF_LOGIN)
        if path.startswith(("/miss", "/chain")):
            return request.reply(404, "no")
        if path.startswith("/other"):
            return request.reply(200, "other page")
        if path.startswith("/b40") and not ok:
            return request.reply(int(path[2:5]), "refused")
        return request.reply(200, _RF_PAGE)


def _rf_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               backend: int, l2: str, faults: bool) -> str:
    load = f"load_module {module};\n" if module else ""
    up = f"proxy_pass http://127.0.0.1:{backend};"
    (root / "conf" / "pw").write_text("", encoding="ascii")
    forms = "".join(
        f"        location /{by}-{to}/ {{ {rule} error_page {status} {target};"
        f"{' cache_turbo_key $request_uri;' if to == 'uri' else ''} {up} }}\n"
        for (by, (rule, status)), (to, (target, _)) in itertools.product(
            _RF_BY.items(), _RF_TO.items()))
    for link, by, to in _RF_CHAIN:
        rule, status = _RF_CHAIN_BY[by]
        inner = {"uri": "/", "nm": "@"}[link] + f"inner-{link}-{by}-{to}"
        forms += f"""
        location /chain-{link}-{by}-{to}/ {{
            cache_turbo off; recursive_error_pages on;
            proxy_intercept_errors on; error_page 404 = {inner}; {up}
        }}
        location {inner} {{
            {rule} rewrite ^ /inner break;
            error_page {status} {_RF_TO[to][0]}; {up}
        }}"""
    (root / "w" / "ok1").write_text("", encoding="ascii")
    # Stale after 1s and then refreshed by the first visitor, for sure.
    stale = ("cache_turbo_valid 1s; cache_turbo_stale_mult 8;"
             " cache_turbo_beta 100000;")
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 64; }}

http {{
    access_log off;
    cache_turbo_zone name=rf 4m;
    proxy_cache_path {root}/pc keys_zone=rfpc:1m;

    server {{
        listen 127.0.0.1:{port};
        root {root}/w;
        cache_turbo rf;
        cache_turbo_valid 60s;
        cache_turbo_lock_timeout {_XA_LOCK_TIMEOUT * sanitizer_time_scale():.0f}s;
        cache_turbo_purge on;
        {l2}
{_xa_fault_location(faults)}
        location / {{ {up} }}
        location @login {{ rewrite ^ /login break; {up} }}
        location /loginv {{ cache_turbo_valid 401 403 60s; {up} }}
        location /loginu {{ cache_turbo_key $request_uri; {up} }}
{forms}
        location /miss/ {{
            proxy_intercept_errors on;
            error_page 404 = /other;
            {up}
        }}
        location @other {{ rewrite ^ /other break; {up} }}
        location /gone-nm/ {{ error_page 404 = @other; }}
        location /gone-uri/ {{ error_page 404 = /other; }}
        location /try-nm/ {{ try_files $uri @other; }}
        location /try-uri/ {{ try_files $uri /other; }}
        location /miss-try/ {{
            recursive_error_pages on; proxy_intercept_errors on;
            error_page 404 = /try-uri/; {up}
        }}
        location /fall/ {{ try_files $uri /other; {up} }}
        location /fall-err/ {{
            error_page 500 /login; try_files $uri /other; {up}
        }}
        location /miss-fall/ {{
            recursive_error_pages on; proxy_intercept_errors on;
            error_page 404 = /fall/; {up}
        }}
        location /miss-fall-err/ {{
            proxy_intercept_errors on; error_page 404 = /fall-err/; {up}
        }}
        location /b403/ {{ cache_turbo_valid 403 60s; {up} }}

        location /b403-pc/ {{
            proxy_intercept_errors on;
            error_page 403 = /login;
            proxy_cache rfpc;
            proxy_cache_key $uri$cookie_s;
            proxy_cache_valid 200 403 60s;
            {up}
        }}

        location /slogin {{ {stale} {up} }}
        location @slogin {{ {stale} proxy_set_header X-Login 1; {up} }}
        location /st-uri/ {{
            {stale} deny 127.0.0.2; error_page 403 = /slogin; {up}
        }}
        location /st-nm/ {{
            {stale} deny 127.0.0.2; error_page 403 = @slogin; {up}
        }}
        location /b403-st/ {{
            {stale} proxy_intercept_errors on; error_page 403 = /slogin; {up}
        }}
        location /b403-stk/ {{
            {stale} cache_turbo_key $request_uri;
            proxy_intercept_errors on; error_page 403 = /loginu; {up}
        }}
    }}

    # No named location, and no error_page where the 404 leads to.
    server {{
        listen 127.0.0.1:{port};
        server_name plain;
        root {root}/w;
        cache_turbo rf;
        cache_turbo_valid 60s;
        cache_turbo_purge on;
        location /other {{ {up} }}
        location /try/ {{ try_files $uri /other; }}
        location /miss-plain/ {{
            proxy_intercept_errors on; error_page 404 = /try/; {up}
        }}
    }}
}}
"""


def _rf_prompt() -> float:
    """An answer quicker than this did not wait out the lock timeout."""
    return (_XA_LOCK_TIMEOUT - 1.0) * sanitizer_time_scale()


def _rf_node(ng: Nginx, l2: str = ""):
    return _xa_node(ng, l2, _rf_config, _RfBackend)


def _rf_get(port: int, path: str, ok: bool, method: str = "GET"):
    """(status, body, x-cache, seconds) for the visitor with the cookie, or for
    the one without it, who also has the denied address."""
    start = time.monotonic()
    conn = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=30,
        source_address=("127.0.0.1" if ok else "127.0.0.2", 0))
    try:
        conn.request(method, path, headers={"Cookie": "s=1"} if ok else {})
        reply = conn.getresponse()
        body = reply.read().decode()
        return (reply.status, body, reply.getheader("X-Cache"),
                time.monotonic() - start)
    finally:
        conn.close()


def _rf_three_rounds(ng: Nginx, by: tuple[str, ...], l2: str = "",
                     l2_keys=None) -> None:
    """For each form of refusal, page /a: refused visitors, then a visitor with
    the cookie, then both. Page /b, where nginx refuses: stored first, then
    asked for by a refused visitor. (The backend is not asked about a stored
    page.) With an L2 the node is restarted between the rounds."""
    forms = [(f"/{b}-{t}/a", b in _RF_BACKEND,
              200 if "=" in target else _RF_BY[b][1], stored)
             for b, (t, (target, stored)) in itertools.product(
                 by, _RF_TO.items())]

    with _rf_node(ng, l2) as (node, backend):

        def ask(path: str, ok: bool, want, checks: int, logins: int):
            before = backend.count(path), backend.count("/login")
            answer = _rf_get(node.port, path, ok)
            who = "with" if ok else "without"
            assert answer[:2] == want, \
                f"{path}: visitor {who} the cookie: {answer}, wanted {want}"
            asked = (backend.count(path) - before[0],
                     backend.count("/login") - before[1])
            assert asked == (checks, logins), \
                f"{path}: visitor {who} the cookie: (page, login page) " \
                f"requests at the backend {asked}, wanted {(checks, logins)}"
            return answer

        def again(stored: bool) -> bool:
            """Ask twice? A login page that is not stored leaves its cross-node
            lock to expire, and the next visitor would wait for that."""
            return stored or l2_keys is None

        def restart(stored: int) -> None:
            if l2_keys is None:
                return
            deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
            while l2_keys() < stored:
                assert time.monotonic() < deadline, \
                    f"{l2_keys()} of {stored} answers reached L2"
                time.sleep(0.02)
            node.stop()
            node.start()

        for path, checked, status, stored in forms:
            ask(path, False, (status, _RF_LOGIN), int(checked), 1)
            if again(stored):
                ask(path, False, (status, _RF_LOGIN), int(checked),
                    int(not stored))
        warm = [(path[:-1] + "b", status, stored)
                for path, checked, status, stored in forms if not checked]
        for path, _, _ in warm:
            ask(path, True, (200, _RF_PAGE), 1, 0)
        total = sum(form[3] for form in forms) + len(warm)
        restart(total)

        for path, status, _ in warm:
            ask(path, False, (status, _RF_LOGIN), 0, 1)
        for path, _, _, _ in forms:
            ask(path, True, (200, _RF_PAGE), 1, 0)
        restart(total + sum(w[2] for w in warm) + len(forms))

        for path, checked, status, stored in forms:
            answer = ask(path, True, (200, _RF_PAGE), 0, 0)
            assert answer[2] == "HIT", f"{path}: page not stored: {answer}"
            if not checked and again(stored):
                ask(path, False, (status, _RF_LOGIN), 0, int(not stored))
                ask(path, True, (200, _RF_PAGE), 0, 0)


def _rf_redis_args(redis: RedisServer):
    redis.cli("FLUSHALL")
    return (_xa_redis(redis) + _XA_SHORT_LOCK,
            lambda: sum("lock:" not in key
                        for key in _xa_redis_keys(redis).split()))


def _rf_memcached_args(mc: MemcachedServer):
    mc.command(b"flush_all\r\n")
    return (_xa_memcached(mc) + _XA_SHORT_LOCK,
            lambda: len(_xa_memcached_keys(mc)))


def _rf_chain(ng: Nginx) -> None:
    """Each form of _RF_CHAIN, page /a: two refused visitors, then the others.
    Page /b: stored first, then asked for by refused visitors. The first
    location asks the backend every time and gets a 404."""
    login, page = (200, _RF_LOGIN), (200, _RF_PAGE)
    wrong = []
    with _rf_node(ng) as (node, backend):

        def ask(path: str, ok: bool, want, pages: int, logins: int,
                method: str = "GET") -> None:
            counted = ("/chain", "/inner", "/ok1", "/login")
            before = [backend.count(c) for c in counted]
            answer = _rf_get(node.port, path, ok, method)[:3]
            asked = [backend.count(c) - n
                     for c, n in zip(counted, before, strict=True)]
            asked = [asked[0], asked[1] + asked[2], asked[3]]
            if answer[:2] != want or asked != [1, pages, logins]:
                wrong.append(f"{path}: {method} {'with' if ok else 'without'} "
                             f"the cookie: {answer}, wanted {want}; (404, page,"
                             f" login page) requests at the backend {asked}, "
                             f"wanted {[1, pages, logins]}")

        for link, by, to in _RF_CHAIN:
            path = f"/chain-{link}-{by}-{to}/a"
            ask(path, False, login, 0, 1)
            ask(path, False, login, 0, 0)
            ask(path, True, page, 1, 0)
            ask(path, True, page, 0, 0)
            if by == "tf":      # a stored page is served before try_files
                continue
            ask(path, False, login, 0, 0)
            path = path[:-1] + "b"
            ask(path, True, page, 1, 0)
            ask(path, False, (200, ""), 0, 1, "HEAD")
            ask(path, False, login, 0, 1)
            ask(path, False, login, 0, 0)
            ask(path, True, page, 0, 0)
    assert not wrong, f"{len(wrong)} wrong answers:\n" + "\n".join(wrong)


def test_refused_by_backend_l1(ng: Nginx) -> None:
    """The backend answers 401 or 403 and error_page shows a login page. That
    page is never stored as the page the visitor asked for, and the backend
    checks every visitor until the page itself is stored."""
    _rf_three_rounds(ng, _RF_BACKEND)


def test_refused_by_nginx_l1(ng: Nginx) -> None:
    """nginx itself refuses (deny, auth_basic, return 403) and error_page shows
    a login page: the refused visitor never gets the stored page. The same when
    a 404 from the backend came first."""
    _rf_three_rounds(ng, _RF_NGINX)
    _rf_chain(ng)


def test_refused_by_backend_redis(ng: Nginx, redis: RedisServer) -> None:
    """Same with every answer carried over by a Redis L2."""
    _rf_three_rounds(ng, _RF_BACKEND, *_rf_redis_args(redis))


def test_refused_by_nginx_redis(ng: Nginx, redis: RedisServer) -> None:
    _rf_three_rounds(ng, _RF_NGINX, *_rf_redis_args(redis))


def test_refused_by_backend_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    """Same with every answer carried over by a memcached L2."""
    _rf_three_rounds(ng, _RF_BACKEND, *_rf_memcached_args(mc))


def test_refused_by_nginx_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    _rf_three_rounds(ng, _RF_NGINX, *_rf_memcached_args(mc))


def _rf_concurrent(ng: Nginx, l2: str) -> None:
    """Six refused visitors at once: the login page is fetched once, and nobody
    waits out cache_turbo_lock_timeout on a claim that is never filled."""
    with _rf_node(ng, l2) as (node, backend):
        backend.delay = 0.1
        for path, checks in (("/b403-eq/c", 6), ("/b403-nm/c", 6),
                             ("/deny-eq/c", 0), ("/deny-nm/c", 0)):
            logins = backend.count("/login")
            with concurrent.futures.ThreadPoolExecutor(6) as pool:
                answers = list(pool.map(
                    lambda _, path=path: _rf_get(node.port, path, False),
                    range(6)))
            logins = backend.count("/login") - logins
            slowest = max(a[3] for a in answers)
            print(f"{path}: {backend.count(path)} checks, {logins} login page "
                  f"requests, slowest answer {slowest:.2f}s")
            assert all(a[:2] == (200, _RF_LOGIN) for a in answers), answers
            assert (backend.count(path), logins) == (checks, 1), backend.hits
            assert slowest < _rf_prompt(), \
                f"{path}: a visitor waited {slowest:.2f}s"
            answer = _rf_get(node.port, path, True)
            assert answer[:2] == (200, _RF_PAGE), f"{path}: {answer}"
            assert answer[3] < _rf_prompt(), f"{path}: {answer}"


def test_refused_concurrent_l1(ng: Nginx) -> None:
    _rf_concurrent(ng, "")


def test_refused_concurrent_redis(ng: Nginx, redis: RedisServer) -> None:
    """The lock TTL is a minute: only a release can free the claim in time."""
    redis.cli("FLUSHALL")
    _rf_concurrent(ng, _xa_redis(redis) + " cache_turbo_lock_ttl 60s;")


def test_refused_concurrent_memcached(ng: Nginx, mc: MemcachedServer) -> None:
    mc.command(b"flush_all\r\n")
    _rf_concurrent(ng, _xa_memcached(mc) + " cache_turbo_lock_ttl 60s;")


def test_refused_other_error_pages_keep_key(ng: Nginx) -> None:
    """An error that is the same for every visitor keeps the key of the URL:
    one backend request, and PURGE of the URL removes what was stored."""
    with _rf_node(ng) as (node, backend):

        def twice(path: str, want, counted: str, fetches: int) -> None:
            before = backend.count(counted)
            answers = [_rf_get(node.port, path, ok) for ok in (False, True)]
            assert [a[:2] for a in answers] == [want, want] \
                and answers[1][2] == "HIT", f"{path}: {answers}"
            assert backend.count(counted) - before == fetches, \
                f"{path}: {backend.hits}"

        other = (200, "other page")
        for path, want, counted in (
                ("/miss/a", other, "/miss"),        # 404 from the backend
                ("/gone-nm/a", other, "/other"),    # no such file
                ("/gone-uri/a", other, "/other"),
                ("/try-nm/a", other, "/other"),
                ("/try-uri/a", other, "/other"),
                ("/miss-try/a", other, "/other"),   # 404, then try_files
                ("/miss-fall/a", other, "/other"),
                ("/miss-fall-err/a", other, "/other"),
                ("http://plain/miss-plain/a", other, "/other"),
                ("/b403/a", (403, "refused"), "/b403")):    # no error_page
            twice(path, want, counted, 1)
            twice(path, want, counted, 0)
            assert _rf_get(node.port, path, True, "PURGE")[0] == 200, path
            twice(path, want, counted, 1)


def _rf_h2_node(ng: Nginx):
    """_rf_node with an HTTP/2 listener on a port of its own."""
    style = http2_style(ng.binary)
    assert style is not None, f"{ng.binary} was built without HTTP/2"
    h2_port = ng.port + PORT_OFFSETS["hostile_l2_redis"]

    def config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               backend: int, l2: str, faults: bool) -> str:
        text = _rf_config(root, port, module, backend, l2, faults)
        up = f"proxy_pass http://127.0.0.1:{backend};"
        (root / "w" / "ix" / "page").write_text("", encoding="ascii")
        old = f"        listen 127.0.0.1:{port};\n        root {root}/w;\n"
        assert text.count(old) == 1, text
        return text.replace(old, f"""{old}
        listen 127.0.0.1:{h2_port}{" http2" if style == "listen" else ""};
        {"http2 on;" if style == "on" else ""}
        location /ix/ {{ index page; }}
        location = /ix/page {{ {up} }}
        location /rw-break/ {{ rewrite ^ /other break; {up} }}
        location /rw-last/ {{ rewrite ^ /other last; }}
        location /tf-nm/ {{
            recursive_error_pages on; try_files /ok$cookie_s =403;
            error_page 403 =200 @login; {up}
        }}
""")

    return _xa_node(ng, "", config, _RfBackend), h2_port


def _rf_h2(port: int, host: str, path: str, ok: bool, method: str = "GET"):
    """(status, body) over HTTP/2, for the same two visitors as _rf_get. `host`
    must be the Host that _rf_get sends, or the keys differ. The method is an
    index into the static table where there is one, as browsers send it: only
    then does nginx use the "GET" of that table."""
    fields = [(":scheme", "http"), (":authority", host),
              (":path", path)]
    if ok:
        fields.append(("cookie", "s=1"))
    block = {"GET": b"\x82", "POST": b"\x83"}.get(
        method, h2.header_block(((":method", method),)))
    conn = h2.H2Conn(port, "127.0.0.1" if ok else "127.0.0.2")
    try:
        conn.streams[1] = h2.Stream()
        conn.send(h2.frame(h2.HEADERS, h2.FLAG_END_HEADERS | h2.FLAG_END_STREAM,
                           1, block + h2.header_block(tuple(fields))))
        reply = conn.wait(1, 30.0)
        assert reply.ended and reply.rst is None, f"{method} {path}: {reply}"
        return reply.status, reply.body.decode()
    finally:
        conn.close()


def test_refused_http2_plain_requests(ng: Nginx) -> None:
    """An ordinary HTTP/2 GET that index, try_files or rewrite sends on is not
    taken for a refusal: it is stored under the key of the URL, like the same
    GET over HTTP/1.1, and PURGE of the URL removes it. Without the POST_READ
    handler this fails only in an optimized build, where the linker keeps one
    "GET" for all of nginx."""
    node_cm, h2_port = _rf_h2_node(ng)
    wrong = []
    with node_cm as (node, backend):

        def h1(path: str):
            return _rf_get(node.port, path, True)[:2]

        def h2_get(path: str):
            return _rf_h2(h2_port, f"127.0.0.1:{node.port}", path, True)

        for path, counted, body in (
                ("/ix/", "/ix/page", _RF_PAGE),
                ("/try-uri/a", "/other", "other page"),
                ("/try-nm/a", "/other", "other page"),
                ("/fall/a", "/other", "other page"),
                ("/fall-err/a", "/other", "other page"),
                ("/rw-break/a", "/other", "other page"),
                ("/rw-last/a", "/other", "other page")):
            for order in ((h2_get, h2_get, h1), (h1, h2_get)):
                before = backend.count(counted)
                answers = [visit(path) for visit in order]
                fetches = backend.count(counted) - before
                if answers != [(200, body)] * len(order) or fetches != 1:
                    wrong.append(f"{path}: {[v.__name__ for v in order]}: "
                                 f"{answers}, {fetches} backend requests, "
                                 "wanted 1")
                purged = _rf_get(node.port, path, True, "PURGE")[0]
                if purged != 200:
                    wrong.append(f"{path}: PURGE: {purged}")
    assert not wrong, f"{len(wrong)} wrong answers:\n" + "\n".join(wrong)


def test_refused_http2_methods(ng: Nginx) -> None:
    """GET, HEAD and POST over HTTP/1.1 and HTTP/2: a refused visitor gets the
    login page and not the stored page, and it is not stored as the page."""
    node_cm, h2_port = _rf_h2_node(ng)
    wrong = []
    with node_cm as (node, backend):

        def h1(path: str, ok: bool, method: str = "GET"):
            return _rf_get(node.port, path, ok, method)[:2]

        def h2_ask(path: str, ok: bool, method: str = "GET"):
            return _rf_h2(h2_port, f"127.0.0.1:{node.port}", path, ok,
                          method)

        def check(path: str, method: str, got, want) -> None:
            if got != want:
                wrong.append(f"{path}: {method}: {got}, wanted {want}")

        forms = [(f"/{by}-{to}/", by in _RF_BACKEND,
                  200 if "=" in _RF_TO[to][0] else status,
                  (by, to) == ("rec", "eq"))
                 for (by, (_, status)), to in itertools.product(
                     _RF_BY.items(), ("eq", "ok", "nm", "keepv"))]
        # Refused after the cache was asked, so a stored page is served.
        forms.append(("/tf-nm/", True, 200, False))
        for (base, late, status, head_limit), method, ask in itertools.product(
                forms, ("GET", "HEAD", "POST"), (h1, h2_ask)):
            name = f"{method.lower()}-{ask.__name__}"
            login = (status, "" if method == "HEAD" else _RF_LOGIN)

            path = f"{base}first-{name}"
            check(path, f"refused {method}", ask(path, False, method), login)
            for visit in (h1, h2_ask):
                check(path, "allowed GET", visit(path, True), (200, _RF_PAGE))

            # README: HEAD with a bare "=" and recursive_error_pages.
            if late or (head_limit and method == "HEAD"):
                continue
            path = f"{base}stored-{name}"
            check(path, "allowed GET", h2_ask(path, True), (200, _RF_PAGE))
            logins = backend.count("/login")
            if ask is h1:       # tells the two pages apart for HEAD too
                answer = _rf_get(node.port, path, False, method)
                check(path, f"refused {method}", answer[:2], login)
                if answer[2] == "HIT":
                    wrong.append(f"{path}: refused {method}: {answer}")
            else:
                check(path, f"refused {method}", ask(path, False, method),
                      login)
            if backend.count("/login") == logins:
                wrong.append(f"{path}: refused {method}: the login page was "
                             "not asked for")
            check(path, "allowed GET", h1(path, True), (200, _RF_PAGE))
    assert not wrong, f"{len(wrong)} wrong answers:\n" + "\n".join(wrong)


def test_refused_proxy_cache_replay(ng: Nginx) -> None:
    """proxy_cache answers the second refused visitor with a stored 403."""
    with _rf_node(ng) as (node, backend):
        for visit in range(3):
            answer = _rf_get(node.port, "/b403-pc/a", False)
            assert answer[:2] == (200, _RF_LOGIN), f"visit {visit}: {answer}"
        assert backend.count("/b403-pc") == 1, \
            f"proxy_cache did not replay the 403: {backend.hits}"
        assert backend.count("/login") == 1, backend.hits
        for state in (None, "HIT"):
            answer = _rf_get(node.port, "/b403-pc/a", True)
            assert answer[:3] == (200, _RF_PAGE, state), answer
        assert backend.count("/b403-pc") == 2, backend.hits


def test_refused_stale_refresh(ng: Nginx) -> None:
    """A stale page is refreshed in the background while refused visitors ask,
    or by a refused visitor. Page and login page stay apart."""
    with _rf_node(ng) as (node, backend):
        page, login = (200, _RF_PAGE), (200, _RF_LOGIN)

        def ask(path: str, ok: bool, want, where: str) -> None:
            answer = _rf_get(node.port, path, ok)
            assert answer[:2] == want, f"{path}: {where}: {answer}"
            assert answer[3] < backend.delay or not backend.delay, \
                f"{path}: {where}: not from cache: {answer}"

        def refreshed(counted: str, total: int) -> None:
            deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
            while backend.count(counted) < total:
                assert time.monotonic() < deadline, \
                    f"no refresh of {counted}: {backend.hits}"
                time.sleep(0.01)

        def settled(mark: int, body: str = "") -> None:
            """Wait until nginx is done with every backend request so far, and
            with an answer `body` after the first `mark` ones."""
            deadline = time.monotonic() + 5.0 * sanitizer_time_scale()
            while (len(backend.done) < len(backend.hits)
                   or (body and body not in backend.done[mark:])):
                assert time.monotonic() < deadline, \
                    f"refresh not finished: {backend.hits}, {backend.done}"
                time.sleep(0.01)

        # The refresh of @slogin asks for the URL, not for the login page: a
        # subrequest starts in the location of the URL.
        denied = (("/st-uri/a", "/slogin", 2), ("/st-nm/a", "/st-nm", 4))
        for path, _, _ in denied:
            ask(path, True, page, "first visit")
            ask(path, False, login, "first visit")
        # /b403-stk/ and its login page /loginu have the same key.
        for path in ("/b403-st/a", "/b403-stk/a"):
            ask(path, True, page, "first visit")
        assert len(backend.hits) == 6, backend.hits

        time.sleep(2.1)     # a whole second past fresh
        backend.delay = 0.5 * sanitizer_time_scale()
        for path, counted, total in denied:
            pages = backend.count(path)
            ask(path, True, page, "stale")
            refreshed(path, pages + 1)
            ask(path, False, login, "page refresh running")
            refreshed(counted, total)
            ask(path, True, page, "both refreshes running")
            ask(path, False, login, "both refreshes running")
        # The backend refuses these refreshes; error_page follows in each and
        # asks for the login page. Both run at once: stale does not last long.
        settled(0)
        mark = len(backend.done)
        logins = {p: backend.count(p) for p in ("/slogin", "/loginu")}
        for path in ("/b403-st/a", "/b403-stk/a"):
            answer = _rf_get(node.port, path, False)
            assert answer[1:3] == (_RF_PAGE, "STALE"), f"{path}: {answer}"
        for path, total in logins.items():
            refreshed(path, total + 1)
        settled(mark, _RF_LOGIN)
        backend.delay = 0.0

        for path, _, _ in denied:
            ask(path, False, login, "after the refresh")
            ask(path, True, page, "after the refresh")
        for path in ("/b403-st/a", "/b403-stk/a"):
            ask(path, True, page, "after a refused refresh")


def test_refused_note_alloc_failure(ng: Nginx) -> None:
    """If the note about the refusal cannot be allocated the request ends in
    500 and nothing is stored."""
    with _rf_node(ng) as (node, backend):
        n = _xa_fail_first_cleanup_add(
            node, "ngx_http_cache_turbo_note_add",
            lambda n: _rf_get(node.port, f"/deny-eq/{n}", False))
        path = f"/deny-eq/{n}"
        logins = backend.count("/login")
        answer = _rf_get(node.port, path, True)
        assert answer[:3] == (200, _RF_PAGE, None), f"{path}: {answer}"
        answer = _rf_get(node.port, path, False)
        assert answer[:3] == (200, _RF_LOGIN, None), f"{path}: {answer}"
        assert backend.count("/login") == logins + 1, backend.hits
