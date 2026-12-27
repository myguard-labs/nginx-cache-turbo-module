# Umbraco + cache-turbo

_Last researched: 2026-11-07 (Umbraco CMS 18.3.1, v17+ token-cookie code)._

Umbraco serves shared published content, but it also has back-office, preview,
member and optional ASP.NET session identities. The stock defaults are
classifiable; customization is the important caveat.

## Preset

```nginx
cache_turbo         ct;
cache_turbo_backend umbraco;
```

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| URI prefixes | `/umbraco` |
| Cookie substrings | `UMB_UCONTEXT=`, `UMB_EXTLOGIN=`, `UMB_PREVIEW=`, `UMB-WEBSITE-PREVIEW-ACCEPT=`, `UMB-XSRF-V=`, `UMB_SESSION=`, `umbAccessToken`, `umbRefreshToken`, `umbPkceCode`, `.AspNetCore.Identity.Application=` |
| Query args | — |

Umbraco 17 stores back-office access, refresh and PKCE material in secure
HTTP-only cookies whose deployed names can carry a `__Host-` prefix. The preset
uses the stable `umbAccessToken`, `umbRefreshToken` and `umbPkceCode` substrings,
so both the prefixed and unprefixed forms match. Do not replace these with exact
cookie-name checks unless the configured prefix is folded into the rule.

The `.AspNetCore.Identity.Application=` row protects the stock member-login
scheme. ASP.NET Core authentication scheme names are configurable: a custom
member scheme can emit a different cookie and therefore needs matching
`cache_turbo_bypass` and `cache_turbo_no_store` rules. `/umbraco` covers the
back office, the management API and the Delivery API
(`/umbraco/delivery/api/v{n}/`), so none of those are cached; ordinary content
still relies on origin `Cache-Control` for personalized output.

<!-- markdownlint-enable MD013 -->

Current source fixes the preview/XSRF literals in
[`Constants-Web.cs`](https://github.com/umbraco/Umbraco-CMS/blob/main/src/Umbraco.Core/Constants-Web.cs),
defaults back-office auth to `UMB_UCONTEXT` in
[`SecuritySettings.cs`](https://github.com/umbraco/Umbraco-CMS/blob/main/src/Umbraco.Core/Configuration/Models/SecuritySettings.cs),
and makes v17+ back-office token cookies from the stable `umbAccessToken`,
`umbRefreshToken` and `umbPkceCode` bases. A configurable site suffix and
`__Host-` prefix do not defeat substring matching.
`UMB_EXTLOGIN` and `UMB_SESSION` are conservative legacy/optional compatibility
guards, not claims about the current default authentication scheme.

Published-page output caching in current Umbraco independently refuses preview
and authenticated requests in
[`DefaultWebsiteOutputCacheRequestFilter.cs`](https://github.com/umbraco/Umbraco-CMS/blob/main/src/Umbraco.Web.Website/Caching/DefaultWebsiteOutputCacheRequestFilter.cs),
and refuses responses with `Set-Cookie`/`no-store` in
[`WebsiteOutputCachePolicy.cs`](https://github.com/umbraco/Umbraco-CMS/blob/main/src/Umbraco.Web.Website/Caching/WebsiteOutputCachePolicy.cs).
cache-turbo follows the same request split and honors the response split.

## Reverse-proxy vhost core

```nginx
http {
    cache_turbo_zone name=ct 256m;

    upstream umbraco {
        server 127.0.0.1:5000;
        keepalive 32;
    }

    server {
        server_name example.com;

        location / {
            cache_turbo         ct;
            cache_turbo_backend umbraco;
            cache_turbo_key     $scheme$host$request_uri;
            cache_turbo_valid   60s;
            cache_turbo_preset  conservative;

            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_http_version 1.1;
            proxy_pass http://umbraco;
        }

        location /umbraco/ {
            cache_turbo off;
            proxy_pass http://umbraco;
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
# Published content: MISS then HIT when origin headers permit it.
curl -s -o /dev/null -D- https://example.com/news | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/news | grep -i x-cache

# Member and preview: never HIT.
curl -s -o /dev/null -D- \
  -H 'Cookie: .AspNetCore.Identity.Application=token' \
  https://example.com/news | grep -i x-cache
curl -s -o /dev/null -D- -H 'Cookie: UMB_PREVIEW=token' \
  https://example.com/news | grep -i x-cache
```

- `SecuritySettings.AuthCookieName` and ASP.NET Identity's application-cookie
  name are configurable. If either differs, add the actual cookie with both
  `cache_turbo_bypass` and `cache_turbo_no_store`. A renamed member cookie is an
  unsafe missed match, not merely a hit-rate issue.
- Custom authentication schemes, member areas and controllers are application
  code. The preset covers Umbraco defaults, not arbitrary ASP.NET extensions.
- Keep `honor` mode. Modern Umbraco's own output-cache eligibility, antiforgery
  `no-store` and `Set-Cookie` decisions are valuable defence in depth.
- A subdirectory install needs `cache_turbo_backend_prefix /site/;`.
