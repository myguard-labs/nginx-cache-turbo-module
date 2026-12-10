#!/usr/bin/env python3
"""Two-identity cache-leak probe for a cache-turbo protected URL.

Primes the URL as identity A, fetches it as identity B, then reverses (prime B,
fetch A). Each identity is a set of request headers (Cookie, Authorization,
...). For every response it records the status, the sha256 of the body and the
privacy headers (Set-Cookie, Cache-Control private/no-store, Vary, X-CT-Status
when present). The verdict compares body hashes and Set-Cookie values across
identities and checks private/no-store responses against X-CT-Status HIT; the
status, Vary and X-CT-Status values are shown by -v. Exit status:

  0  the identities stayed separated (verdict line starts with "OK")
  1  one identity received the other's body or Set-Cookie, or a response that
     declared itself private/no-store was served from the cache
     (verdict line starts with "LEAK")
  2  usage or transport error, or a non-2xx response or a body over 8 MiB
     (verdict line starts with "ERROR")

The URL must be one whose origin response differs per identity. If the origin
legitimately returns the same body to both identities the probe cannot tell a
shared body from a leaked one and reports LEAK; point it at an
identity-specific URL. The same holds for a Set-Cookie the origin sends to
everyone (a static locale or consent cookie): it is reported as a leak.

Usage:
  cache-turbo-identity-probe.py URL -A 'Cookie: sid=alice' -B 'Cookie: sid=bob'
  cache-turbo-identity-probe.py URL -A 'Authorization: Bearer a' \\
      -B 'Authorization: Bearer b' -A 'Accept-Language: en' -B 'Accept-Language: en'

-A / -B repeat to add several headers to one identity. Standard library only.
"""
import argparse
import hashlib
import http.client
import re
import ssl
import sys
import urllib.parse

MAX_BODY = 8 * 1024 * 1024
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
BAD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


class ProbeError(Exception):
    """Message built by the probe from non-secret data only; safe to print.
    Every other exception (http.client, socket, ssl, urllib.parse, ...) can
    carry a header value, token or URL userinfo and is reported by type name."""


class Resp:
    def __init__(self, status, body, headers):
        self.status = status
        self.sha = hashlib.sha256(body).hexdigest()
        self.set_cookie = tuple(v for k, v in headers if k.lower() == "set-cookie")
        self.cache_control = ",".join(
            v.lower() for k, v in headers if k.lower() == "cache-control")
        self.vary = ",".join(v for k, v in headers if k.lower() == "vary")
        self.ct_status = next(
            (v for k, v in headers if k.lower() == "x-ct-status"), None)

    @property
    def private(self):
        return "private" in self.cache_control or "no-store" in self.cache_control

    def brief(self):
        return f"{self.status}/{self.sha[:12]}"

    def detail(self):
        return (f"{self.brief()} ct={self.ct_status or '-'} "
                f"vary={self.vary or '-'} cc={self.cache_control or '-'} "
                f"set-cookie={len(self.set_cookie)}")


def cookie_names(values):
    """Cookie names only (text before the first '='): values and attributes
    can be session tokens and must never reach the output."""
    return sorted({v.partition("=")[0].strip() or "?" for v in values})


def parse_headers(items, who):
    out = []
    for item in items:
        name, sep, value = item.partition(":")
        name = name.strip()
        if not sep or not name:
            raise ProbeError(f"identity {who}: bad header (want 'Name: value'); "
                             "the value is not echoed")
        if not TOKEN.match(name):
            raise ProbeError(f"identity {who}: invalid header name; the "
                             "header is not echoed")
        if BAD_VALUE.search(value):
            raise ProbeError(f"identity {who}: header {name} has a control "
                             "character (CR, LF, NUL ...) in its value; the "
                             "value is not echoed")
        out.append((name, value.strip()))
    return out


def fetch(url, headers, timeout):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ProbeError("bad URL (want http:// or https:// with a host)")
    if u.scheme == "https":
        conn = http.client.HTTPSConnection(
            u.hostname, u.port, timeout=timeout,
            context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    target = u.path or "/"
    if u.query:
        target += "?" + u.query
    try:
        conn.putrequest("GET", target, skip_host=True,
                        skip_accept_encoding=True)
        names = {n.lower() for n, _ in headers}
        if "host" not in names:
            host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
            conn.putheader("Host", host + (f":{u.port}" if u.port else ""))
        conn.putheader("Accept-Encoding", "identity")
        conn.putheader("Connection", "close")
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        try:
            body = resp.read(MAX_BODY + 1)
        except http.client.IncompleteRead as exc:
            raise ProbeError("truncated response body (peer closed early after "
                             f"{len(exc.partial)} bytes)") from exc
        if len(body) > MAX_BODY:
            raise ProbeError(f"response body over {MAX_BODY} bytes; the probe "
                             "hashes the whole body")
        # a bounded read() returns a short body without raising when the peer
        # closes before Content-Length bytes; the unread remainder is in length
        if resp.length:
            raise ProbeError("truncated response body (peer closed early, "
                             f"{resp.length} declared bytes missing)")
        return Resp(resp.status, body, resp.getheaders())
    finally:
        conn.close()


def check_round(first_name, first_resp, second_name, second_resp):
    """Findings for: first identity primed, second identity fetched."""
    found = []
    if second_resp.sha == first_resp.sha:
        found.append(f"{second_name} received {first_name}'s body "
                     f"({first_resp.brief()})")
    cookies = set(first_resp.set_cookie) & set(second_resp.set_cookie)
    if cookies:
        found.append(f"{second_name} received {first_name}'s Set-Cookie "
                     f"{cookie_names(cookies)}")
    if first_resp.private and second_resp.ct_status == "HIT":
        found.append(f"{second_name} got a cache HIT after {first_name} "
                     "primed a private/no-store response")
    return found


def probe(url, a_headers, b_headers, timeout):
    ids = {"A": a_headers, "B": b_headers}
    findings = []
    trace = []

    def get(name):
        r = fetch(url, ids[name], timeout)
        if not 200 <= r.status < 300:
            raise ProbeError(
                f"identity {name} got status {r.status}; the probe needs "
                "2xx, identity-specific responses (give the final URL)")
        return r

    for first, second in (("A", "B"), ("B", "A")):
        r1 = get(first)
        r2 = get(second)
        r3 = get(first)
        trace.append(f"{first}: {r1.detail()} | {second}: {r2.detail()} | "
                     f"{first} again: {r3.detail()}")
        findings += check_round(first, r1, second, r2)
        # the primed identity must keep its own representation afterwards
        if r3.sha != r1.sha and r3.sha == r2.sha:
            findings.append(f"{first} received {second}'s body after "
                            f"{second} was fetched ({r2.brief()})")
        # a cookie the other identity got, that the primed identity did not
        # have first, must not reach the primed identity on its repeat fetch
        stray = (set(r3.set_cookie) & set(r2.set_cookie)) - set(r1.set_cookie)
        if stray:
            findings.append(f"{first} received {second}'s Set-Cookie "
                            f"{cookie_names(stray)} after {second} was fetched")
    return findings, trace


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    ap.add_argument("url")
    ap.add_argument("-A", action="append", default=[], metavar="HEADER",
                    help="identity A request header 'Name: value' (repeatable)")
    ap.add_argument("-B", action="append", default=[], metavar="HEADER",
                    help="identity B request header 'Name: value' (repeatable)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="print the per-round status/body-hash trace")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        if not args.A or not args.B:
            raise ProbeError("both -A and -B need at least one header")
        a = parse_headers(args.A, "A")
        b = parse_headers(args.B, "B")
        if a == b:
            raise ProbeError("identity A and B are the same header set")
        findings, trace = probe(args.url, a, b, args.timeout)
    except ProbeError as exc:
        print(f"ERROR {exc}")
        return 2
    except (ValueError, OSError, http.client.HTTPException) as exc:
        # library text can embed header values, tokens or URL userinfo
        print(f"ERROR request failed ({type(exc).__name__}); details are not "
              "echoed because they can contain header values or credentials")
        return 2
    if args.verbose:
        for line in trace:
            print(f"# {line}")
    if findings:
        print("LEAK " + "; ".join(findings))
        return 1
    print("OK identities stayed separated (2 rounds)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
