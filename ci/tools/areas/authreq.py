"""cache-turbo runtime tests: auth_request and satisfy in front of a cached page.

The access rules of a location run before the cache is asked. A visitor whom
they refuse never gets the cached page, an allowed visitor gets it without a
backend fetch, and the auth backend is asked for every visitor. The auth
subrequest is never answered from the cache, also when its location caches.
Every test counts the fetches of the page backend and of the auth backend.
The build needs --with-http_auth_request_module (ci-build.sh).
Tests live here; the fixtures and helpers stay in test_runtime_base.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import pathlib
import threading
from collections.abc import Iterator

from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, Nginx

from areas.place import _PlBackend

# Visitors, told apart by their address.
_AR_OK = "127.0.0.1"
_AR_NO = "127.0.0.2"       # the auth backend refuses it
_AR_OTHER = "127.0.0.3"    # the auth backend lets it in


class _ArAuth:
    """Refuses _AR_NO, lets everybody else in with an answer that may be
    cached. Records the site of every question."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        auth = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:
                auth.hits.append((self.headers.get("Host") or "").split(":")[0])
                status = 403 if self.headers.get("X-Who") == _AR_NO else 200
                self.send_response(status)
                self.send_header("Cache-Control", "public, max-age=60")
                self.send_header("Content-Length", "4")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"AUTH")

            do_HEAD = do_GET

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def count(self, site: str) -> int:
        return self.hits.count(site)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _ArNode:
    """nginx with a page backend and an auth backend."""

    def __init__(self, node: Nginx) -> None:
        self.node = node
        self.page = _PlBackend("P")
        self.auth = _ArAuth()

    def get(self, site: str, path: str, who: str,
            method: str = "GET") -> tuple[int, str, str | None]:
        """(status, body, x-cache)"""
        conn = http.client.HTTPConnection("127.0.0.1", self.node.port,
                                          timeout=30, source_address=(who, 0))
        try:
            conn.request(method, path, headers={"Host": site})
            reply = conn.getresponse()
            return (reply.status, reply.read().decode("ascii", "replace"),
                    reply.getheader("X-Cache"))
        finally:
            conn.close()

    def refused(self, site: str, path: str, who: str) -> None:
        for method in ("GET", "HEAD"):
            status, body, state = self.get(site, path, who, method)
            assert status == 403 and state is None and body[:1] != "P", \
                f"{site} {path}: {who}, {method}: {status} {state} {body!r}"

    def counts(self, site: str) -> tuple[int, int]:
        """(fetches of the page backend, questions to the auth backend)"""
        return self.page.count(site), self.auth.count(site)

    def close(self) -> None:
        self.page.close()
        self.auth.close()


def _ar_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
               ar: _ArNode) -> str:
    load = f"load_module {module};\n" if module else ""
    page = ("cache_turbo pl; cache_turbo_valid 60s; "
            f"proxy_pass http://127.0.0.1:{ar.page.port};")
    rule = "auth_request /auth;"

    def auth(cache: str = "") -> str:
        return (f"location = /auth {{ internal; {cache}"
                "proxy_pass_request_body off; "
                'proxy_set_header Content-Length ""; '
                "proxy_set_header Host $host; "
                "proxy_set_header X-Who $remote_addr; "
                f"proxy_pass http://127.0.0.1:{ar.auth.port}; }}")

    plain = f"location / {{ {rule} {page} }} "
    sites = {
        "plain": plain + auth(),
        "cached-auth": plain + auth("cache_turbo pl; "
                                    "cache_turbo_valid 60s; "),
        # cache on for the whole server, the rule only where try_files leads
        "app": "cache_turbo pl; cache_turbo_valid 60s; "
               "location / { try_files /none @app; } "
               f"location @app {{ {rule} "
               f"proxy_pass http://127.0.0.1:{ar.page.port}; }} " + auth(),
        "any": f"location / {{ satisfy any; allow {_AR_OK}; deny all; "
               f"{rule} {page} }} " + auth(),
        "all": f"location / {{ satisfy all; deny {_AR_OTHER}; "
               f"{rule} {page} }} " + auth(),
    }
    servers = "".join(
        f"    server {{\n        listen 127.0.0.1:{port};\n"
        f"        server_name {name};\n        root {root}/w;\n"
        f"        proxy_set_header Host $host;\n        {text}\n    }}\n"
        for name, text in sites.items())
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 128; }}

http {{
    access_log off;
    cache_turbo_zone name=pl 1m;

{servers}}}
"""


@contextlib.contextmanager
def _ar_node(ng: Nginx) -> Iterator[_ArNode]:
    """One-worker nginx with its own backends. It borrows the fault_alloc port:
    the node lives only inside its own test."""
    root = ng.root.parent / "authreq"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)
    ar = _ArNode(node)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        for name in ("conf", "logs", "w"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "conf" / "nginx.conf").write_text(
            _ar_config(root, node.port, node.module, ar), encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield ar
        node.stop()
        node.assert_clean_logs()
    finally:
        try:
            node.stop()
        finally:
            ar.close()


def _ar_gate(ng: Nginx, site: str) -> None:
    """One location with auth_request: a page that is not cached, then the same
    page cached."""
    with _ar_node(ng) as ar:
        # Not cached: the refused visitor causes no page fetch and stores
        # nothing, so the allowed one after it still misses.
        ar.refused(site, "/a", _AR_NO)
        assert ar.counts(site) == (0, 2), ar.counts(site)
        first = ar.get(site, "/a", _AR_OK)
        assert first[:2] == (200, "P1") and first[2] != "HIT", first
        assert ar.counts(site) == (1, 3), ar.counts(site)

        # Cached: every visitor is asked about, no allowed one costs a fetch.
        ar.refused(site, "/a", _AR_NO)
        assert ar.counts(site) == (1, 5), ar.counts(site)
        for who in (_AR_OK, _AR_OTHER, _AR_OK):
            got = ar.get(site, "/a", who)
            assert got == (200, "P1", "HIT"), (who, got)
        assert ar.counts(site) == (1, 8), ar.counts(site)


def test_authreq_gate(ng: Nginx) -> None:
    _ar_gate(ng, "plain")


def test_authreq_gate_cached_subrequest(ng: Nginx) -> None:
    """The auth location caches too. It is asked every time all the same."""
    _ar_gate(ng, "cached-auth")


def test_authreq_gate_after_try_files(ng: Nginx) -> None:
    """auth_request in the location that try_files leads to."""
    _ar_gate(ng, "app")


def test_authreq_satisfy_any(ng: Nginx) -> None:
    """The address or the auth backend lets a visitor in."""
    with _ar_node(ng) as ar:
        ar.refused("any", "/a", _AR_NO)
        assert ar.counts("any") == (0, 2), ar.counts("any")
        first = ar.get("any", "/a", _AR_OTHER)
        assert first[:2] == (200, "P1") and first[2] != "HIT", first
        assert ar.counts("any") == (1, 3), ar.counts("any")
        for who in (_AR_OK, _AR_OTHER):
            got = ar.get("any", "/a", who)
            assert got == (200, "P1", "HIT"), (who, got)
        ar.refused("any", "/a", _AR_NO)
        # _AR_OK is let in by its address; nginx does not ask for it
        assert ar.counts("any") == (1, 6), ar.counts("any")


def test_authreq_satisfy_all(ng: Nginx) -> None:
    """The address and the auth backend both have to let a visitor in."""
    with _ar_node(ng) as ar:
        for who in (_AR_NO, _AR_OTHER):
            ar.refused("all", "/a", who)
        before = ar.counts("all")
        assert before[0] == 0, before
        first = ar.get("all", "/a", _AR_OK)
        assert first[:2] == (200, "P1") and first[2] != "HIT", first
        for who in (_AR_NO, _AR_OTHER):
            ar.refused("all", "/a", who)
        got = ar.get("all", "/a", _AR_OK)
        assert got == (200, "P1", "HIT"), got
        # _AR_OTHER is refused by its address; nginx does not ask for it
        assert ar.counts("all") == (1, 6), ar.counts("all")
