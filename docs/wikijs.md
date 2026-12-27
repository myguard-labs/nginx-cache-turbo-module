# Wiki.js + cache-turbo

_Last researched: 2026-11-07 (Wiki.js 3.1.1 and 2.5.315)._

Wiki.js published pages can be shared for logged-out visitors. Authentication
uses a fixed JWT cookie, while the globally installed Express session is not
saved for untouched guests. The preset leaves arbitrary published page paths
cacheable and removes the identity, editor, source and API surfaces.

## Preset

```nginx
cache_turbo         ct;
cache_turbo_backend wikijs;
```

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| Cookie substrings | `jwt=`, `connect.sid=`, `loginRedirect=`, `wikiSession=` |
| URI prefixes | `/a`, `/d`, `/e`, `/h`, `/p`, `/s`, `/u`, `/login`, `/logout`, `/register`, `/verify`, `/login-reset`, `/graphql`, `/graphql-subscriptions`, `/_api/auth`, `/_mcp`, `/_scim`, `/_terminal`, `/_collab` |
| Query args | — |

<!-- markdownlint-enable MD013 -->

Wiki.js configures `express-session` with `saveUninitialized: false` in
[`server/master.js`](https://github.com/requarks/wiki/blob/main/server/master.js),
so merely viewing a public page does not create the default `connect.sid`
cookie. Its authentication middleware extracts identity from the
`Authorization` header or fixed `jwt` cookie in
[`server/helpers/security.js`](https://github.com/requarks/wiki/blob/main/server/helpers/security.js).
cache-turbo's generic `Authorization` floor covers the header form; this preset
covers the cookie form and OAuth sessions.

The controller routes and ACL checks are visible in
[`server/controllers/common.js`](https://github.com/requarks/wiki/blob/main/server/controllers/common.js).
Published page HTML includes the effective permissions and navigation for the
current group. All logged-in group variants carry `jwt` and bypass; logged-out
visitors share the single guest-group representation. Wiki.js 3.x (Fastify, 3.1.1) replaces
the `jwt` cookie with a `wikiSession` session cookie (`saveUninitialized: false`,
so guests stay cookie-free; also set when a guest unlocks a password-protected
page) and serves its private API on `/_api`, `/_mcp`, `/_scim`, `/_terminal`
and `/_collab`. The 2.x rows are kept for installs still on 2.x. API keys in 3.x
are `Bearer` only (generic floor); `/_user`, `/_site` and `/_icons` are public by
design and stay cacheable.

## Reverse-proxy vhost core

```nginx
http {
    cache_turbo_zone name=ct 256m;

    upstream wikijs {
        server 127.0.0.1:3000;
        keepalive 32;
    }

    server {
        server_name wiki.example.com;

        location / {
            cache_turbo         ct;
            cache_turbo_backend wikijs;
            cache_turbo_key     $scheme$host$request_uri;
            cache_turbo_valid   60s;
            cache_turbo_preset  conservative;

            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_http_version 1.1;
            proxy_pass http://wikijs;
        }
    }
}
```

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
# Published page: MISS then HIT when origin headers permit it.
curl -s -o /dev/null -D- https://wiki.example.com/guide | grep -i x-cache
curl -s -o /dev/null -D- https://wiki.example.com/guide | grep -i x-cache

# Authenticated, editor and GraphQL requests: never HIT.
curl -s -o /dev/null -D- -H 'Cookie: jwt=token' \
  https://wiki.example.com/guide | grep -i x-cache
curl -s -o /dev/null -D- https://wiki.example.com/e/guide | grep -i x-cache
curl -s -o /dev/null -D- https://wiki.example.com/graphql | grep -i x-cache
```

- This preset covers Wiki.js 2.x and 3.x (verified against 3.1.1). Re-audit
  cookie and route literals after a major release.
- Keep `cache_turbo_cache_control honor`. Token renewal explicitly emits
  `Cache-Control: no-store`, and the module's `Set-Cookie` floor is defence in
  depth for login redirects and third-party authentication strategies.
- Custom middleware, proxy authentication or extensions can add identity
  channels and private routes. Add matching bypass and no-store rules; a fixed
  app preset cannot infer custom code.
- Wiki.js' official troubleshooting guide says subfolder installs are not
  supported. Put it on a host/subdomain instead of relying on
  `cache_turbo_backend_prefix` for a production Wiki.js mount.
