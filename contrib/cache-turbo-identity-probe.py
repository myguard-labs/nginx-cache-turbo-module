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

Attribution runs over all six fetches in request order, across both rounds. A
response for one identity is a leak when its body or one of its cookie
name=value pairs was already received by the other identity and never by this
one; an identity repeating its own body or cookie is fine. Output names cookies
only (an unparsable one prints "<unnamed-cookie>"), never values.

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


def cookie_pair(value):
    """The name=value pair of a Set-Cookie header: the first ';' segment only,
    so attributes never take part in the comparison."""
    return value.split(";", 1)[0].strip()


def cookie_names(pairs):
    """Cookie names only: values and attributes can be session tokens and must
    never reach the output. A pair that is not a valid name=value prints a
    fixed placeholder, never its text."""
    out = set()
    for pair in pairs:
        name, sep, _ = pair.partition("=")
        name = name.strip()
        out.add(name if sep and TOKEN.match(name) else "<unnamed-cookie>")
    return sorted(out)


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


def probe(url, a_headers, b_headers, timeout):
    ids = {"A": a_headers, "B": b_headers}
    findings = []
    trace = []
    # what each identity has received so far, across both rounds
    seen_body = {"A": set(), "B": set()}
    seen_cookie = {"A": set(), "B": set()}
    count = [0]

    def get(name):
        other = "B" if name == "A" else "A"
        r = fetch(url, ids[name], timeout)
        if not 200 <= r.status < 300:
            raise ProbeError(
                f"identity {name} got status {r.status}; the probe needs "
                "2xx, identity-specific responses (give the final URL)")
        count[0] += 1
        n = count[0]
        pairs = {cookie_pair(v) for v in r.set_cookie}
        # a body or cookie the other identity already received, that this
        # identity never had before, came from the other identity's response
        if r.sha in seen_body[other] and r.sha not in seen_body[name]:
            findings.append(f"request {n}: {name} received {other}'s body "
                            f"({r.brief()})")
        stray = (pairs & seen_cookie[other]) - seen_cookie[name]
        if stray:
            findings.append(f"request {n}: {name} received {other}'s "
                            f"Set-Cookie {cookie_names(stray)}")
        seen_body[name].add(r.sha)
        seen_cookie[name] |= pairs
        return r

    for first, second in (("A", "B"), ("B", "A")):
        r1 = get(first)
        r2 = get(second)
        r3 = get(first)
        trace.append(f"{first}: {r1.detail()} | {second}: {r2.detail()} | "
                     f"{first} again: {r3.detail()}")
        if r1.private and r2.ct_status == "HIT":
            findings.append(f"{second} got a cache HIT after {first} "
                            "primed a private/no-store response")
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
