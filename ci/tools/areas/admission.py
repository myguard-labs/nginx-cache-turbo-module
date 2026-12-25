"""cache-turbo runtime tests: cache_turbo_zone admission=on and the min_uses
window, judged by the number of origin fetches.

Every page is in a location with cache_turbo_lock off, so a miss leaves no
marker and the store is the place where admission is asked.
Tests live here; the fixtures and helpers stay in test_runtime_base.
test_runtime star-imports this module (run_named.py, lint-orphan-tests.py).
"""

from __future__ import annotations

import collections
import contextlib
import http.server
import json
import pathlib
import threading
import time
from collections.abc import Iterator

from test_runtime_base import *
from test_runtime_base import PORT_OFFSETS, Nginx

# 40 kB bodies in a 1 MB zone: the zone holds about two dozen pages
_ADM_BODY = 40000


class _AdmOrigin:
    """Answers every path with a large body and counts the fetches per path.
    Paths under /v also say Vary: Accept-Language."""

    def __init__(self) -> None:
        self.hits: collections.Counter[str] = collections.Counter()
        origin = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:
                origin.hits[self.path] += 1
                lang = self.headers.get("Accept-Language") or "-"
                data = f"{self.path} {lang} ".encode("ascii")
                data += b"x" * (_ADM_BODY - len(data))
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                if self.path.split("/")[-1].startswith("v"):
                    self.send_header("Vary", "Accept-Language")
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)


def _adm_config(root: pathlib.Path, port: int, module: pathlib.Path | None,
                origin_port: int, extra: str = "") -> str:
    load = f"load_module {module};\n" if module else ""
    pages = f"""
            cache_turbo_key      $uri;
            proxy_pass http://127.0.0.1:{origin_port};"""
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 64; }}

http {{
    access_log off;
    proxy_buffers 8 16k;
    cache_turbo_zone name=adm 1m admission=on;
    cache_turbo_zone name=plain 1m;

    server {{
        listen 127.0.0.1:{port};
        cache_turbo_valid 300s;
        cache_turbo_auto_vary on;
        cache_turbo_lock off;
        cache_turbo_scan_resistant off;

        location /adm/ {{
            cache_turbo          adm;{pages}
        }}

        location /plain/ {{
            cache_turbo          plain;{pages}
        }}

        location /mu/ {{
            cache_turbo                 plain;
            cache_turbo_min_uses        2;
            cache_turbo_min_uses_window 1;{pages}
        }}

{extra.format(pages=pages)}
        location = /_adm   {{ cache_turbo_admin adm; }}
        location = /_plain {{ cache_turbo_admin plain; }}
    }}
}}
"""


@contextlib.contextmanager
def _adm_node(ng: Nginx, extra: str = "") -> Iterator[tuple[Nginx, _AdmOrigin]]:
    """One-worker nginx with its own origin. It borrows the fault_alloc port:
    the node lives only inside its own test."""
    origin = _AdmOrigin()
    root = ng.root.parent / "admission"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], origin.port,
                 ng.runner_raw, ng.single_process)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        (root / "conf").mkdir(parents=True, exist_ok=True)
        (root / "logs").mkdir(parents=True, exist_ok=True)
        (root / "conf" / "nginx.conf").write_text(
            _adm_config(root, node.port, node.module, origin.port,
                        extra),
            encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    origin.thread.start()
    try:
        node.write_config()
        node.config_test()
        node.start()
        yield node, origin
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()
        origin.server.shutdown()
        origin.server.server_close()


def _adm_get(port: int, path: str, lang: str | None = None) -> str | None:
    """GET a page, check that the body is this page's, return X-Cache."""
    headers = {"Accept-Language": lang} if lang else None
    status, body, h = fetch_raw(port, path, headers=headers)
    assert status == 200 and len(body) == _ADM_BODY, \
        f"{path}: {status}, {len(body)} bytes"
    assert body.startswith(f"{path} {lang or '-'} "), \
        f"{path} {lang}: another page's body {body[:60]!r}"
    return h.get("x-cache")


def _adm_stat(port: int, zone: str, name: str) -> int:
    status, body, _ = fetch_raw(port, f"/_{zone}")
    assert status == 200, f"admin {zone}: {status}"
    return int(json.loads(body)[name])


def _adm_fill(port: int, zone: str, ask_again: bool = True) -> list[str]:
    """Store one-hit pages until the zone has evicted one. Returns the pages
    still held, in the order stored. With ask_again each is asked twice more,
    so it has been asked for three times; that can reorder the LRU, which moves
    a hit entry at most once a second."""
    pages: list[str] = []
    while _adm_stat(port, zone, "evictions") == 0:
        assert len(pages) < 60, "the zone never filled"
        pages.append(f"/{zone}/p{len(pages)}")
        _adm_get(port, pages[-1])
    held = pages[_adm_stat(port, zone, "evictions"):]
    assert len(held) >= 5, f"only {len(held)} pages fit"
    for _ in range(2 if ask_again else 0):
        for path in held:
            assert _adm_get(port, path) == "HIT", f"{path} is not held"
    return held


def _adm_until_hit(port: int, path: str, lang: str | None = None) -> bool:
    return any(_adm_get(port, path, lang) == "HIT" for _ in range(8))


def test_admission_new_page_stored_while_room(ng: Nginx) -> None:
    """A new page is stored while the zone has room, however popular the page
    it would otherwise be compared with."""
    with _adm_node(ng) as (node, origin):
        for _ in range(5):
            _adm_get(node.port, "/adm/hot")
        _adm_get(node.port, "/adm/new")
        assert _adm_get(node.port, "/adm/new") == "HIT", "new page not stored"
        assert origin.hits["/adm/new"] == 1
        assert origin.hits["/adm/hot"] == 1
        assert _adm_stat(node.port, "adm", "admission_refused") == 0


def test_admission_full_zone_frequency_decides(ng: Nginx) -> None:
    """In a full zone a one-hit page pushes nothing out, and a page asked for
    as often as the oldest entry takes its place."""
    with _adm_node(ng) as (node, origin):
        held = _adm_fill(node.port, "adm")
        evicted = _adm_stat(node.port, "adm", "evictions")
        fetched = {p: origin.hits[p] for p in held}

        _adm_get(node.port, "/adm/once")
        assert _adm_stat(node.port, "adm", "evictions") == evicted
        assert _adm_stat(node.port, "adm", "admission_refused") == 1
        # A hit moves an entry at most once a second. Let one pass so that
        # these all move, which leaves held[-1] the newest.
        time.sleep(1.1)
        for path in held:
            assert _adm_get(node.port, path) == "HIT", f"{path} pushed out"
        assert {p: origin.hits[p] for p in held} == fetched

        # every held page has now been asked for four times
        assert _adm_until_hit(node.port, "/adm/often"), "never stored"
        assert origin.hits["/adm/often"] == 4, origin.hits["/adm/often"]
        assert _adm_stat(node.port, "adm", "evictions") == evicted + 1
        assert _adm_get(node.port, held[-1]) == "HIT"


def test_admission_full_zone_auto_vary(ng: Nginx) -> None:
    """An auto-Vary page gets into a full zone: its marker is not judged, its
    variant is judged like any page."""
    with _adm_node(ng) as (node, origin):
        _adm_fill(node.port, "adm")
        assert _adm_until_hit(node.port, "/adm/v", "de"), "variant never stored"
        assert origin.hits["/adm/v"] == 3, origin.hits["/adm/v"]
        assert _adm_get(node.port, "/adm/v", "de") == "HIT"
        assert origin.hits["/adm/v"] == 3


def test_admission_off_full_zone(ng: Nginx) -> None:
    """With admission off every miss is stored, in a full zone too: one fetch
    for each new page, and the oldest entry is the one that goes."""
    with _adm_node(ng) as (node, origin):
        # no hits on the held pages: the LRU order stays the store order
        held = _adm_fill(node.port, "plain", ask_again=False)
        for path in ("/plain/once", "/plain/often"):
            _adm_get(node.port, path)
            assert _adm_get(node.port, path) == "HIT", f"{path} not stored"
            assert origin.hits[path] == 1
        assert _adm_get(node.port, "/plain/v", "de") is None
        assert _adm_get(node.port, "/plain/v", "de") == "HIT"
        assert origin.hits["/plain/v"] == 1
        assert _adm_stat(node.port, "plain", "admission_refused") == 0
        _adm_get(node.port, held[0])
        assert origin.hits[held[0]] == 2, "the oldest page was not evicted"
        assert _adm_get(node.port, held[-1]) == "HIT"


def test_min_uses_window_counts_again(ng: Nginx) -> None:
    """min_uses 2 with a window: after a miss that is too old, two misses in
    quick succession store the page."""
    with _adm_node(ng) as (node, origin):
        _adm_get(node.port, "/mu/page")
        time.sleep(2.2)
        _adm_get(node.port, "/mu/page")
        _adm_get(node.port, "/mu/page")
        assert _adm_get(node.port, "/mu/page") == "HIT", "never stored"
        assert origin.hits["/mu/page"] == 3, origin.hits["/mu/page"]


_ADM_WINDOW_UNITS = """
        location /mus/ {{
            cache_turbo                 plain;
            cache_turbo_min_uses        2;
            cache_turbo_min_uses_window 1s;{pages}
        }}

        location /mum/ {{
            cache_turbo                 plain;
            cache_turbo_min_uses        2;
            cache_turbo_min_uses_window 1m;{pages}
        }}
"""


def test_min_uses_window_time_units(ng: Nginx) -> None:
    """A window given with a time unit is read with that unit: after 2.2s a
    1s window has restarted the miss count, a 1m window has not."""
    with _adm_node(ng, _ADM_WINDOW_UNITS) as (node, origin):
        _adm_get(node.port, "/mus/page")
        _adm_get(node.port, "/mum/page")
        time.sleep(2.2)
        _adm_get(node.port, "/mus/page")
        _adm_get(node.port, "/mum/page")
        assert _adm_get(node.port, "/mum/page") == "HIT", "1m: not stored"
        assert origin.hits["/mum/page"] == 2, origin.hits["/mum/page"]
        _adm_get(node.port, "/mus/page")
        assert origin.hits["/mus/page"] == 3, origin.hits["/mus/page"]
        assert _adm_get(node.port, "/mus/page") == "HIT", "1s: never stored"
