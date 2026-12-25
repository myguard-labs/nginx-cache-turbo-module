"""cache-turbo runtime tests: the request cookie index (key cookies and the
preset cookie value rules).

test_runtime star-imports this module, so every test is reachable as
``test_runtime.<name>`` and as a bare name inside run_all().
"""

from __future__ import annotations

import contextlib
import time

from test_runtime_base import *

from areas.core import _FaultAlloc, _kd_get, _kd_prime, _key_delim_node

_MATCH_C = "src/ngx_http_cache_turbo_match.c"


def _cookie_config(root: pathlib.Path, port: int,
                   module: pathlib.Path | None, origin_port: int,
                   faults: bool) -> str:
    load = f"load_module {module};\n" if module else ""
    fault = ""
    if faults:      # the directive exists only in a fault-injection build
        fault = """
        location = /__fault_alloc {
            cache_turbo_test_fault_alloc;
        }
"""
    locations = ""
    for prefix, extra in (
            ("diy", "cache_turbo_key_cookie seg;"),
            ("av", "cache_turbo_key_cookie seg; cache_turbo_auto_vary on;"),
            ("mg", "cache_turbo_backend magento;"),
            ("bb", "cache_turbo_backend phpbb;"),
            ("wp", "cache_turbo_backend wordpress;"),
            ("xf", "cache_turbo_backend xenforo;"),
            ("smf", "cache_turbo_backend smf;"),
            ("plain", "")):
        locations += f"""
        location /{prefix}/ {{
            cache_turbo          ck;
            {extra}
            proxy_pass http://127.0.0.1:{origin_port};
        }}
"""
    return f"""{load}worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;

events {{ worker_connections 64; }}

http {{
    access_log off;
    cache_turbo_zone name=ck 8m;

    server {{
        listen 127.0.0.1:{port};
        cache_turbo_valid 300s;
        cache_turbo_purge on;
        underscores_in_headers on;
{fault}{locations}
    }}
}}
"""


@contextlib.contextmanager
def _cookie_node(ng: Nginx):
    """One-worker nginx for the cookie tests. It borrows the fault_alloc port:
    the private nodes live only inside their own test."""
    root = ng.root.parent / "cookie-index"
    node = Nginx(ng.binary, ng.module, root,
                 ng.port + PORT_OFFSETS["fault_alloc"], ng.origin_port,
                 ng.runner_raw, ng.single_process)

    def write_config(sr_off: bool = False) -> None:
        del sr_off
        (root / "conf").mkdir(parents=True, exist_ok=True)
        (root / "logs").mkdir(parents=True, exist_ok=True)
        (root / "conf" / "nginx.conf").write_text(
            _cookie_config(root, node.port, node.module, node.origin_port,
                           ng.fault_injection),
            encoding="ascii")

    node.write_config = write_config  # type: ignore[method-assign]
    node.write_config()
    node.config_test()
    node.start()
    try:
        yield node
        node.stop()
        node.assert_clean_logs()
    finally:
        node.stop()


def _purge(port: int, path: str, headers: dict | None = None) -> str:
    status, body, _ = fetch_raw(port, path, method="PURGE", headers=headers)
    assert status == 200, f"PURGE {path} {headers!r}: {status} {body!r}"
    return body.strip()


def _gone(port: int, path: str, headers: dict | None, old: str) -> None:
    state, body = _kd_get(port, path, headers)
    assert state != "HIT" and body != old, \
        f"{path} {headers!r} survived the PURGE: {state} {body!r}"


def _kept(port: int, path: str, headers: dict | None, old: str) -> None:
    got = _kd_get(port, path, headers)
    assert got == ("HIT", old), \
        f"{path} {headers!r} was not left alone: {got!r}, wanted {old!r}"


def test_cookie_key_purge_one_variant(ng: Nginx) -> None:
    """PURGE with a key cookie drops that cookie's entry and no other, for a
    configured cookie and for a preset's; without the cookie it drops only the
    anonymous entry."""
    with _cookie_node(ng) as node:
        for prefix, name in (("diy", "seg"), ("mg", "X-Magento-Vary")):
            a = {"Cookie": f"{name}=a"}
            b = {"Cookie": f"{name}=b"}

            page = f"/{prefix}/with"
            body_a = _kd_prime(node.port, page, a)
            body_b = _kd_prime(node.port, page, b)
            anon = _kd_prime(node.port, page)
            reply = _purge(node.port, page, a)
            assert reply == '{"purged":1}', f"{prefix}: {reply}"
            _kept(node.port, page, b, body_b)
            _kept(node.port, page, None, anon)
            _gone(node.port, page, a, body_a)

            page = f"/{prefix}/without"
            body_a = _kd_prime(node.port, page, a)
            anon = _kd_prime(node.port, page)
            reply = _purge(node.port, page)
            assert reply == '{"purged":1}', f"{prefix}: {reply}"
            _kept(node.port, page, a, body_a)
            _gone(node.port, page, None, anon)


def test_cookie_key_purge_auto_vary(ng: Nginx) -> None:
    """With auto-Vary on top of a key cookie, PURGE drops every language
    variant of that cookie's entry and none of the anonymous ones."""
    with _cookie_node(ng) as node:
        page = "/av/page?v=al"
        seg, anon = {}, {}
        for lang in ("de", "en"):
            seg[lang] = _kd_prime(node.port, page, {
                "Cookie": "seg=a", "Accept-Language": lang})
            anon[lang] = _kd_prime(node.port, page, {"Accept-Language": lang})
        assert len({*seg.values(), *anon.values()}) == 4

        _purge(node.port, page, {"Cookie": "seg=a"})
        for lang in ("de", "en"):
            _kept(node.port, page, {"Accept-Language": lang}, anon[lang])
            _gone(node.port, page, {"Cookie": "seg=a",
                                    "Accept-Language": lang}, seg[lang])


def test_cookie_index_duplicates(ng: Nginx) -> None:
    """A repeated cookie name: the key takes the first value, and the value
    rules see every value, so a guest value cannot hide a member value."""
    with _cookie_node(ng) as node:
        first = _kd_prime(node.port, "/diy/dup", {"Cookie": "seg=a"})
        other = _kd_prime(node.port, "/diy/dup", {"Cookie": "seg=b"})
        assert first != other
        _kept(node.port, "/diy/dup", {"Cookie": "seg=a; seg=b"}, first)
        _kept(node.port, "/diy/dup", {"Cookie": "seg=b; seg=a"}, other)

        anon = _kd_prime(node.port, "/bb/dup")
        _kept(node.port, "/bb/dup", {"Cookie": "x_u=1; x_u=1"}, anon)
        for cookie in ("x_u=1; x_u=42", "x_u=42; x_u=1"):
            state, body = _kd_get(node.port, "/bb/dup", {"Cookie": cookie})
            assert state is None and body != anon, \
                f"{cookie!r} did not bypass: {state} {body!r}"
        _kept(node.port, "/bb/dup", None, anon)


def test_cookie_index_alloc_failure(ng: Nginx) -> None:
    """When the cookie index cannot be built, the cookies are unknown, not
    absent: a GET is refused, PURGE answers 500 and deletes nothing, and a
    preset rule bypasses the cache."""
    source = (pathlib.Path(__file__).resolve().parents[3]
              / _MATCH_C).read_text().splitlines()
    start = next(i for i, line in enumerate(source)
                 if line.startswith(
                     "ngx_http_cache_turbo_cookie_index_add("))
    first = next(i for i in range(start, len(source))
                 if "ngx_palloc(r->pool" in source[i])
    last = next(i for i in range(first, len(source))
                if source[i].rstrip().endswith(";"))
    # a call spread over several lines may report any of them
    sites = tuple(f"{_MATCH_C}:{i + 1}" for i in range(first, last + 1))

    # more than the 16 pairs the index holds without allocating
    many = "".join(f"c{i}=1; " for i in range(20))
    seg = {"Cookie": many + "seg=a"}
    guest = {"Cookie": many + "x_u=1"}

    with _cookie_node(ng) as node:
        fault = _FaultAlloc(node.port)

        def send(n: int, path: str, headers: dict, method: str = "GET"):
            """Arm n and send one request. Returns (status, body, headers)
            if the index growth was the call that failed, else None; a
            dropped connection has status None."""
            fault.ctl(f"?n={n}")
            try:
                got = fetch_raw(node.port, path, method=method,
                                headers=headers)
            except (http.client.RemoteDisconnected, ConnectionResetError):
                got = (None, "", {})
            report = fault.ctl("?n=0")
            if report["fired"] == "1" and report["site"].endswith(sites):
                return got
            return None

        for n in range(1, 80):
            path = f"/diy/get{n}"
            anon = _kd_prime(node.port, path)
            got = send(n, path, seg)
            if got is None:
                continue
            assert got[0] in (None, 500) and got[1] != anon, \
                f"GET with unreadable cookies: {got[0]} {got[1]!r}"
            _kept(node.port, path, None, anon)
            break
        else:
            raise AssertionError(f"no GET reached {sites}")

        for n in range(1, 80):
            path = f"/diy/purge{n}"
            anon = _kd_prime(node.port, path)
            body = _kd_prime(node.port, path, seg)
            got = send(n, path, seg, method="PURGE")
            if got is None:
                continue
            assert got[0] == 500, \
                f"PURGE with unreadable cookies: {got[0]} {got[1]!r}"
            _kept(node.port, path, None, anon)
            _kept(node.port, path, seg, body)
            break
        else:
            raise AssertionError(f"no PURGE reached {sites}")

        for n in range(1, 80):
            path = f"/bb/get{n}"
            anon = _kd_prime(node.port, path)
            got = send(n, path, guest)
            if got is None:
                continue
            assert got[0] == 200 and got[1] != anon \
                and "x-cache" not in got[2], \
                f"preset rule did not bypass: {got[0]} {got[1]!r} {got[2]}"
            _kept(node.port, path, None, anon)
            break
        else:
            raise AssertionError(f"no preset GET reached {sites}")


def test_cookie_index_cost(ng: Nginx) -> None:
    """6000 distinct cookies cost a key-cookie location about what they cost a
    plain one. The minimum of 15 hits, so a busy host does not decide it."""
    letters = "abcdefghijklmnopqrst"
    names = [a + b + c for a in letters for b in letters
             for c in letters][:6000]

    with _cookie_node(ng) as node:
        def best(path: str) -> float:
            def get() -> tuple[str | None, float]:
                conn = http.client.HTTPConnection("127.0.0.1", node.port,
                                                  timeout=HTTP_TIMEOUT)
                try:
                    begin = time.perf_counter()
                    conn.putrequest("GET", path)
                    # four headers, each within one large header buffer
                    for i in range(0, len(names), 1500):
                        conn.putheader("Cookie", ";".join(
                            x + "=" for x in names[i:i + 1500]))
                    conn.endheaders()
                    resp = conn.getresponse()
                    resp.read()
                    spent = time.perf_counter() - begin
                    assert resp.status == 200, f"{path}: {resp.status}"
                    return resp.getheader("x-cache"), spent
                finally:
                    conn.close()

            get()
            times = []
            for _ in range(15):
                state, spent = get()
                assert state == "HIT", f"{path}: {state}"
                times.append(spent)
            return min(times)

        plain = best("/plain/cost")
        keyed = best("/diy/cost")
        assert keyed < 8 * plain, \
            f"6000 cookies: key cookie {keyed * 1000:.2f} ms, " \
            f"plain {plain * 1000:.2f} ms"


def test_cookie_name_member(ng: Nginx) -> None:
    """A login cookie spelled as PHP would still read it ("." and " " become
    "_", an array or an unclosed "[") is never stored, so the guest after it
    gets the guest page. The origin numbers each body, so two different bodies
    are two fetches."""
    cases = (
        ("wp", "wordpress.logged_in_x=1"),
        ("wp", "wordpress logged_in_x=1"),
        ("wp", "wordpress[logged_in_x=1"),
        ("wp", "wordpress.logged_in_[x]=1"),
        ("bb", "x.u=42"),
        ("bb", "x[u=42"),
        ("bb", "x.u[a]=42"),
    )
    with _cookie_node(ng) as node:
        for i, (prefix, cookie) in enumerate(cases):
            page = f"/{prefix}/member{i}"
            member = []
            for _ in range(2):
                state, body = _kd_get(node.port, page, {"Cookie": cookie})
                assert state is None, f"{cookie!r} was cached: {state} {body!r}"
                member.append(body)
            assert member[0] != member[1], f"{cookie!r} was stored: {member}"
            guest = _kd_prime(node.port, page)
            assert guest not in member, \
                f"{cookie!r}: the guest got a member page {guest!r}"
            state, body = _kd_get(node.port, page, {"Cookie": cookie})
            assert state is None and body != guest, \
                f"{cookie!r} read the guest page: {state} {body!r}"

        anon = _kd_prime(node.port, "/wp/control")
        _kept(node.port, "/wp/control",
              {"Cookie": "_ga=GA1.2.3; theme.mode=x"}, anon)
        anon = _kd_prime(node.port, "/bb/control")
        _kept(node.port, "/bb/control", {"Cookie": "x.u=1"}, anon)


def test_cookie_name_key(ng: Nginx) -> None:
    """A key cookie spelled in another way PHP reads as the same name gets an
    entry of its own: it neither reads nor fills the anonymous entry or the
    entry of the exact name, for a preset's cookie and a configured one."""
    cases = (
        ("xf", "xf_style_id", ("xf.style_id=2", "xf[style_id=2",
                               "xf_style_id[a]=2", "xf_style_id =2")),
        ("diy", "seg", ("seg[a]=2", "seg =2")),
    )
    with _cookie_node(ng) as node:
        for prefix, name, spellings in cases:
            exact = {"Cookie": f"{name}=2"}
            for i, cookie in enumerate(spellings):
                page = f"/{prefix}/key{i}"
                other = {"Cookie": cookie}
                own = _kd_prime(node.port, page, other)
                anon = _kd_prime(node.port, page)
                named = _kd_prime(node.port, page, exact)
                assert len({own, anon, named}) == 3, \
                    f"{cookie!r} shares an entry: {own!r} {anon!r} {named!r}"
                _kept(node.port, page, other, own)
                _kept(node.port, page, None, anon)
                _kept(node.port, page, exact, named)


def test_cookie_name_args(ng: Nginx) -> None:
    """A login argument name that PHP would still read as "action" bypasses:
    leading spaces, an unclosed "[" and a NUL."""
    with _cookie_node(ng) as node:
        for i, query in enumerate(("+action=login", "%20%20action=login",
                                   "action[=login", "action%5B=login",
                                   "action%00x=login")):
            page = f"/smf/arg{i}?{query}"
            first = _kd_get(node.port, page)
            second = _kd_get(node.port, page)
            assert first[0] is None and second[0] is None \
                and first[1] != second[1], \
                f"{query!r} did not bypass: {first} {second}"
        _kd_prime(node.port, "/smf/arg?+action=display")


def test_method_override_underscore_bypass(ng: Nginx) -> None:
    """CT1222A-METHOD-OVERRIDE: with underscores_in_headers on, nginx passes
    "X_HTTP_Method_Override" on and a CGI-style backend reads it as
    X-HTTP-Method-Override, so its answer is never stored as the page."""
    with _cookie_node(ng) as node:
        for i, name in enumerate(("X_HTTP_Method_Override",
                                  "X_Method_Override", "X_HTTP_Method")):
            page = f"/plain/override{i}"
            other = {name: "DELETE"}
            first = _kd_get(node.port, page, other)
            second = _kd_get(node.port, page, other)
            assert first[0] is None and second[0] is None \
                and first[1] != second[1], \
                f"{name} did not bypass: {first} {second}"
            guest = _kd_prime(node.port, page)
            assert guest not in (first[1], second[1]), \
                f"{name}: its answer was stored as the page"


def test_cookie_name_ordinary_key(ng: Nginx, redis: RedisServer) -> None:
    """The stored name of an ordinary key-cookie request is unchanged, also
    with other cookies beside it, so entries survive an upgrade."""
    with _key_delim_node(ng, redis.port) as node:
        headers = {"Cookie": "a.b=1; seg=blue; s.eg=3; seg_x=2"}
        _kd_prime(node.port, "/l2c/plain", headers)
        # tag, name length, value length (native uint32), name, value
        text = ("/l2c/plain\x1f" + struct.pack("<II", 3, 4).decode("ascii")
                + "segblue")
        want = l2_key(text, "kd:")
        deadline = time.monotonic() + 3.0 * sanitizer_time_scale()
        while redis.cli("EXISTS", want) != "1":
            assert time.monotonic() < deadline, \
                (f"no L2 entry {want} for {text!r}; have "
                 f"{redis.cli('--scan', '--pattern', 'kd:*')!r}")
            time.sleep(0.02)
