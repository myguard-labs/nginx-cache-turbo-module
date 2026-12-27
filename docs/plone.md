# Plone + cache-turbo

_Last researched: 2026-11-07 (Plone 6.2.2; Volto 19.7.0)._

Plone has a substantial anonymous publishing surface and a mature cache-header
ecosystem. cache-turbo should complement those headers, not override them.

## Preset

```nginx
cache_turbo         ct;
cache_turbo_backend plone;   # implies cache_turbo_cache_control honor
```

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| Cookie substrings | `__ac=`, `_ZopeId=`, `statusmessages=`, `I18N_LANGUAGE=`, `auth_token=` |
| URI prefixes | `/login`, `/logout`, `/register`, `/passwordreset`, `/mail_password`, `/manage`, `/@@login` |
| Query args | — |

<!-- markdownlint-enable MD013 -->

Plone's current cookie-auth tests pin `__ac` as the successful-login cookie in
[`testCookieAuth.py`](https://github.com/plone/Products.CMFPlone/blob/master/src/Products/CMFPlone/tests/testCookieAuth.py),
and the login view marks its response `private` in
[`browser/login/login.py`](https://github.com/plone/Products.CMFPlone/blob/master/src/Products/CMFPlone/browser/login/login.py).
The other cookies cover Zope browser sessions, flash/status messages and an
explicit language override. `Products.statusmessages` stores its messages in the
fixed `statusmessages` cookie; `Products.Sessions` defaults the browser ID to
`_ZopeId`.

`auth_token` is the login cookie of Volto, the default Plone 6 frontend: its
server-side rendering reads it, and a proxy in front of Volto never sees the
backend's `__ac`. API calls with a `Bearer` header are covered by the generic
`Authorization` floor.

Why bypass language instead of keying it? Plone can also negotiate language from
host/path and `Accept-Language`; folding only one cookie into a cache key would
pretend to model the whole policy. A conservative bypass is safer and affects
only visitors carrying an override.

## Reverse-proxy vhost core

```nginx
http {
    cache_turbo_zone name=ct 256m;

    upstream plone {
        server 127.0.0.1:8080;
        keepalive 16;
    }

    server {
        server_name example.com;

        location / {
            cache_turbo         ct;
            cache_turbo_backend plone;
            cache_turbo_key     $scheme$host$request_uri;
            cache_turbo_valid   60s;
            cache_turbo_preset  conservative;

            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_http_version 1.1;
            proxy_pass http://plone;
        }
    }
}
```

If Plone is published under `/site/`, add
`cache_turbo_backend_prefix /site/;` so root login/manage rules rebase.

## Origin failure: stale-if-error

By default this module can serve a stale cached copy when the origin returns
5xx; nginx turns a refused connection into a 502 and a hung one into a 504, so
a dead origin is covered. If the response supplies no `stale-if-error`,
`cache_turbo_keep_stale` provides the fallback window — it defaults to `24h`,
and `cache_turbo_keep_stale off` removes that fallback. An honored response
`stale-if-error` takes precedence. An honored `must-revalidate` disables
ordinary stale serving, including stale-if-error. `cache_turbo_use_stale`
selects which statuses count as "down" (default: every 5xx); listing any
tokens replaces the default rather than extending it. When no cache
fallback handles the request, `error_page` can handle nginx-generated gateway
errors. See [nginx error handling](../README.md#what-outage-handling-cannot-do)
for the interception settings needed for eligible upstream response statuses.

The open circuit breaker has a separate fallback. A cacheable request that
reaches the open breaker can receive a retained copy selected for that request
at any age, including outside the ordinary stale windows. If no such copy is
available, the module sends its own `503` with `Retry-After` by default,
bypassing the origin and `error_page`.

```nginx
cache_turbo_keep_stale   2h;
cache_turbo_valid   60s;
```

This example configures a fresh TTL of `60s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Verify and caveats

```bash
# Published page: MISS then HIT only if Plone's headers permit it.
curl -s -o /dev/null -D- https://example.com/news | grep -Ei 'x-cache|cache-control'
curl -s -o /dev/null -D- https://example.com/news | grep -Ei 'x-cache|cache-control'

# Auth/status state: never HIT.
curl -s -o /dev/null -D- -H 'Cookie: __ac=token' \
  https://example.com/news | grep -i x-cache
curl -s -o /dev/null -D- -H 'Cookie: statusmessages=encoded' \
  https://example.com/news | grep -i x-cache
```

- Do not set `cache_turbo_cache_control ignore`. Plone and
  `plone.app.caching` know more about workflow state, permissions and purge than
  a fixed preset does.
- A Zope BrowserIdManager can rename `_ZopeId`. If yours does, add the actual
  cookie to `cache_turbo_bypass` **and** `cache_turbo_no_store`.
- Add-ons can introduce anonymous personalization and traversal views. Logged-in
  traversal views such as `folder/@@edit` are caught by `__ac`; an add-on that
  authenticates some other way needs its own rule.
