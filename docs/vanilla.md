# Vanilla Forums + cache-turbo

_Last researched: 2026-11-07_

Caching a legacy self-hosted Vanilla Forums board. The stock preset does **not**
match current Vanilla SaaS cookie names; identify which product you run and
verify its cookie on the wire before relying on it.

- [The short version](#the-short-version)
- [The identity cookie, and the caveat](#the-identity-cookie-and-the-caveat)
- [The API (`/api/`) and the front-controller caveat](#the-api-api-and-the-front-controller-caveat)
- [Vhost](#vhost)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend vanilla;
```

## The identity cookie, and the caveat

Vanilla's identity cookie (`Gdn_CookieIdentity::SetIdentity()`) is written
**only** at login/SSO time — an HMAC-signed opaque payload keyed off a
site-specific cookie salt. Unlike phpBB/SMF/XenForo, a true guest never
receives *that* cookie, so presence classifies a member with no value
predicate needed. Its name is not fixed: it is `Garden.Cookie.Name`, whose
stock default is `Vanilla` (`conf/config-defaults.php`), so the preset matches
the substring **`Vanilla=`** — the default name plus its delimiter — in the
Cookie header. The trailing `=` is deliberate: it excludes the
`Vanilla-tk` (guest-issued) and `Vanilla-Vv` siblings that share the base
prefix (see below).
A renamed cookie (`Garden.Cookie.Name` changed) will not match and needs a
hand-written `cache_turbo_bypass` **plus a matching `cache_turbo_no_store`** —
the bypass skips only the lookup and still stores the member's page.

**Product boundary — read this before using the preset.** The current vendor KB
[Cookies Used in Vanilla](https://success.vanillaforums.com/kb/articles/86-cookies-used-in-vanilla)
documents the SaaS login cookie as `vf_[your-site]_%`: the site component and
random hash make its name installation-specific. It also documents related
anonymous `%-tk` and `%-Vv` cookies and the `vf-%-sid` workflow session. The
stock `Vanilla=` literal matches none of them, and a broad `vf_` substring would
also catch non-identity cookies. For SaaS, inspect the exact login-cookie name
and match that full name plus `=` in a `map`, then use the result for both
bypass and no-store:

```nginx
map $http_cookie $vanilla_saas_member {
    default                              0;
    "~*(^|;\s*)vf_your_site_exact_hash=" 1;
}

cache_turbo_bypass   $vanilla_saas_member;
cache_turbo_no_store $vanilla_saas_member;
```

The shipped literal instead rests on surviving community forks of the
**Garden**-era self-hosted tree
(last pushed ~2013), where `Garden.Cookie.Name` defaults to `'Vanilla'` in
`conf/config-defaults.php` and `SetIdentity()`/`GetIdentity()` live in
`library/core/class.cookieidentity.php`. That is a decade-stale snapshot of a
codebase that has since been rewritten; the former upstream repository remains
unavailable. Treat the legacy cookie shape below as plausible-but-unverified and
**confirm it on your own self-hosted install** before going live:

```bash
curl -s -o /dev/null -D- https://forum.example.com/ | grep -i set-cookie
# a clean first-ever request must show NO "Vanilla=" identity cookie here
```

**The prefix collision the `=` avoids:** the same base name prefixes two more
anonymous cookies documented by the vendor: `Vanilla-tk`, the CSRF transient
key, and `Vanilla-Vv`, the roughly 20-minute sliding visit tracker. A
bare-prefix rule would match `Vanilla-tk` and serve
**BYPASS** to every returning guest, leaving the cache to answer only
cookie-less first hits and crawlers. Matching `Vanilla=` instead anchors on the
identity cookie's delimiter, so `Vanilla-tk` and `Vanilla-Vv` fall through and
ordinary anonymous traffic still gets cached. If you rename
`Garden.Cookie.Name`, the same reasoning applies to your prefix: match
`<name>=`, not `<name>`.

If your install (or a plugin/SSO integration) sets the identity cookie
`Vanilla=` for anonymous visitors too, the failure is a **hit-rate** one, not a
leak: the preset bypasses on the cookie's *presence*, so those guests simply
bypass the cache and are served from the origin. Nothing private is stored, and
no guest response is captured under a shared key. You do not need
`cache_turbo off`. Confirm it with `$cache_turbo_status` (see
[Checking it works](#checking-it-works)) — a board-wide `BYPASS` on
anonymous traffic is the tell — and if it costs you too much, narrow the rule
with a hand-verified `cache_turbo_bypass` on a cookie your guests do not get.

## The API (`/api/`) and the front-controller caveat

Vanilla's API v2 is **Bearer-authenticated**, which makes it the same
header-auth class as `magento /rest`, `drupal /jsonapi` and `xenforo /api/`. An
API client sends no `Vanilla=` cookie, so the cookie rule above is structurally
blind to it; the preset therefore ships the URI row **`/api/`**.

The prefix comes from the official `vanilla` organisation's current client
(`knowledge-porter`, `src/HttpClients/VanillaClient.php:49` sends
`Authorization: Bearer` and `:60` requests `GET /api/v2/knowledge-bases`), as
the former `github.com/vanilla/vanilla` repository no longer exists. There is
no release to cite.

The API and the other preset URI rows evaluate the current normalized URI.
The vhost classifies the original API, dashboard, account, messaging and
posting paths in its PHP handler. Update the map for the routes used by your
installation. See [private routes](README.md#keep-private-routes-outside-the-cache).

## Vhost

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $vanilla_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:dashboard|entry|messages|post|api)(?:[/?]|$) 1;
    }

    server {
        listen 443 ssl http2;
        server_name forum.example.com;
        root /var/www/vanilla;
        index index.php;

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       vanilla;
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $vanilla_private_route;
            cache_turbo_no_store      $vanilla_private_route;

            cache_turbo_valid         60s;
            cache_turbo_valid         404 410 1m;
            cache_turbo_preset        balanced;

            include                   fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass  unix:/run/php/php-fpm.sock;
        }

        location ~* \.(css|js|png|jpe?g|gif|webp|svg|woff2?)$ {
            cache_turbo off;
            expires 30d;
            access_log off;
        }

        location = /_cache {
            cache_turbo_admin on;
            allow 127.0.0.1;
            deny  all;
        }
    }
}
```

## Checking it works

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

```bash
# guest discussion: MISS then HIT
curl -s -o /dev/null -D- https://forum.example.com/discussion/1/hello \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://forum.example.com/discussion/1/hello \
    | grep -i x-cache-turbo  # HIT

# THE ONE THAT MATTERS: a logged-in member must be BYPASS.
curl -s -o /dev/null -D- -H 'Cookie: Vanilla=abc.signed.payload' \
     https://forum.example.com/discussion/1/hello | grep -i x-cache-turbo     # BYPASS

# a returning GUEST carrying only -tk / -Vv must still be cacheable:
# the rule matches "Vanilla=", which neither of those contains.
curl -s -o /dev/null -D- -H 'Cookie: Vanilla-Vv=1; Vanilla-tk=2' \
     https://forum.example.com/discussion/1/hello | grep -i x-cache-turbo     # HIT

# dashboard / entry (login/register/SSO): BYPASS
curl -s -o /dev/null -D- https://forum.example.com/dashboard/ \
    | grep -i x-cache-turbo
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
cache_turbo_keep_stale    2h;
cache_turbo_valid         60s;
```

This example configures a fresh TTL of `60s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Gotchas

> **Subdirectory installs.** This preset's URI rules are root-relative literals
> matched from byte 0 of `r->uri`, so an install mounted under a subdirectory
> (`/shop/`, `/forum/`, …) matches **none** of them — the admin surface
> included. Declare the mount with `cache_turbo_backend_prefix /forum/;` and the
> preset URI tier is compared against the rebased path. Scoping the nginx
> `location` does **not** substitute: it routes requests, it does not rewrite
> `r->uri`. See [frameworks.md](frameworks.md).

- **The preset is legacy self-hosted only.** The current vendor KB directly
  confirms that SaaS uses per-site `vf_*` cookie names, which do not match
  `Vanilla=`. The legacy literal itself still rests on Garden-era forks because
  the former upstream repository is unavailable. Confirm with a live anonymous
  and member `curl` before trusting it in production (see caveat above).
- **The `-tk` (guest-issued) and `-Vv` cookies share the `Vanilla` prefix** — the preset
  matches `Vanilla=` rather than `Vanilla` so those two do not trip it and
  returning guests stay cacheable. Keep that `=` in mind if you write your own
  `cache_turbo_bypass` (and its `cache_turbo_no_store` partner) for a renamed cookie.
- **Query-string routing (`?p=/entry/signin`) dodges the URI bypasses.** The
  `/dashboard` and `/entry/` bypass rules match the request *path*; with
  `Garden.RewriteUrls` off the route lives in the `p=` query arg and `r->uri` is
  just `/index.php`, so those surfaces won't be recognised. Enable pretty URLs
  (as in the vhost above) or add your own `cache_turbo_bypass` **and**
  `cache_turbo_no_store` (a bypass alone still stores).
- **A guest-issued identity `Vanilla=` cookie on your install breaks this preset
  silently** — no known stock trigger writes it for a guest, but a plugin or
  SSO integration could.
- **`Set-Cookie` responses are never stored** and `Authorization` requests are
  never cached, regardless of preset.

## PHP settings / gotchas

Vanilla-specific PHP-FPM notes for the box behind this cache:

- **`Garden.Cookie.Name` drives the whole cookie family.** The identity cookie,
  the `-tk` CSRF token and the `-Vv` visit tracker all take this prefix (default
  `Vanilla`). If an operator sets it in `conf/config.php`
  (`$Configuration['Garden']['Cookie']['Name']`), the preset's `Vanilla=`
  substring stops matching — retune with `cache_turbo_bypass` **and
  `cache_turbo_no_store`**, keyed on
  `<your-name>=` so the `-tk` / `-Vv` siblings stay out of it. The SaaS naming
  `vf_[site]_<hash>` is a different prefix and never matches; this preset targets
  the self-hosted open-source build.
- **`Gdn_Cache` is a *separate* layer.** Vanilla has its own object cache
  (`Cache.Method` — default `dirtycache`, optionally `memcached` or `apc`) that
  memoises config, sessions and permissions inside PHP. It caches nothing at the
  HTTP layer, so it neither helps nor conflicts with cache-turbo — the two stack.
  Leave memcached/APCu enabled for logged-in (BYPASS) traffic; it is what keeps
  the un-cached member path fast.
- **Never let `/dashboard` or `entry/*` be cached at the app layer either.** The
  preset already BYPASSes them at the edge; make sure no Vanilla plugin
  full-page-caches admin or auth routes underneath.
- **OPcache on**, with a comfortable `opcache.memory_consumption` (Vanilla is a
  large PHP tree) and `opcache.validate_timestamps=0` in production (bump the
  revalidation manually on deploy).
- **`memory_limit` ≥ 256M.** Dashboard rebuilds, addon/utility structure runs and
  large imports (Porter) are memory-hungry; the default 128M can OOM them.
- **`max_execution_time` for the utility/cron runner.** `/utility/update`,
  `utility/structure` and the analytics/queue cron can run for minutes; give the
  CLI/cron FPM pool (or `php` CLI) a high or unlimited `max_execution_time` so a
  schema update doesn't die mid-run. Front-end pool can stay short.

## See also

- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/README.md`](README.md) — all presets
