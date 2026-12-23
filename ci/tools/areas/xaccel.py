"""cache-turbo runtime tests: requests sent on by X-Accel-Redirect.

Such an answer was given to one visitor, so it is never looked up or stored.
Tests live here; the fixtures and helpers stay in test_runtime_base.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import http.client
import http.server
import pathlib
import socket
import threading
import time
from typing import ClassVar

from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, MemcachedServer, Nginx, RedisServer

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
                self.wfile.write(data)

            def do_GET(self) -> None:
                path = self.path
                backend.hits.append(path)
                ok = "s=1" in (self.headers.get("Cookie") or "")
                if path.startswith("/raw"):
                    return self.reply(200, "SECRET-proxied")
                if path.startswith("/page"):
                    return self.reply(200, "plain page")
                if backend.down:
                    return self.reply(500, "down")
                if not ok:
                    if path.startswith("/pub"):
                        return self.reply(200, "public page")
                    return self.reply(403, "no")
                time.sleep(backend.delay)
                stem = "/" + path.split("/")[1].rstrip("0123456789")
                target = ("/files/x.txt" if stem == "/pub"
                          else backend.TARGETS[stem])
                return self.reply(200, "", X_Accel_Redirect=target)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def count(self, prefix: str) -> int:
        return sum(1 for path in self.hits if path.startswith(prefix))

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _xa_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               backend: int, l2: str, faults: bool) -> str:
    load = f"load_module {module};\n" if module else ""
    fault = ""
    if faults:      # the directive exists only in a fault-injection build
        fault = """
        location = /__fault_alloc {
            cache_turbo off;    # else its own report is cached
            cache_turbo_test_fault_alloc;
        }
"""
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
        cache_turbo_lock_timeout {_XA_LOCK_TIMEOUT:.0f}s;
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
def _xa_node(ng: Nginx, l2: str = ""):
    """One-worker nginx plus its own backend. It borrows the fault_alloc port:
    such nodes live only inside their own test."""
    backend = _XaBackend()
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
            _xa_config(root, node.port, node.module, backend.port, l2,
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
        node.stop()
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
            assert slowest < _XA_LOCK_TIMEOUT - 1.0, \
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


def test_xaccel_mark_alloc_failure(ng: Nginx) -> None:
    """If the mark for later passes cannot be allocated the request ends in
    500 and nothing is stored."""
    source = (pathlib.Path(__file__).resolve().parents[3]
              / "src/ngx_http_cache_turbo_access.c").read_text().splitlines()
    start = source.index("ngx_http_cache_turbo_after_xaccel(ngx_http_request_t"
                         " *r)")
    line = next(i + 1 for i in range(start, len(source))
                if "ngx_pool_cleanup_add(r->pool" in source[i])
    site = f"src/ngx_http_cache_turbo_access.c:{line}"

    with _xa_node(ng) as (node, backend):
        fault = _FaultAlloc(node.port)
        for n in range(1, 60):
            path = f"/f{n}"
            fault.ctl(f"?n={n}")
            try:
                status, body, _ = _xa_get(node.port, path, cookie=True)
            except (http.client.RemoteDisconnected, ConnectionResetError):
                status, body = None, ""
            report = fault.ctl("?n=0")
            if report["fired"] == "1" and report["site"].endswith(site):
                assert status == 500 and "SECRET" not in body, \
                    f"{path}: {status} {body!r}"
                _xa_refused(node.port, path, "after the failure")
                _xa_allowed(node.port, path, "SECRET-file", "after")
                break
        else:
            raise AssertionError(f"no request reached {site}: {backend.hits}")
