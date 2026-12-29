# TYPO3 + cache-turbo

_Last researched: 2026-11-07 (TYPO3 v14.3.10)_

Caching a TYPO3 (v11–v14) frontend. A lazy-session bypass preset — same shape
as [kirby](kirby.md) — but with a real, **fails-unsafe** caveat that the kirby
and wagtail presets do not have. Read the [one condition](#the-one-condition--and-why-it-is-not-safe)
section before you ship this.

- [The short version](#the-short-version)
- [What the preset matches](#what-the-preset-matches)
- [The one condition — and why it is NOT safe](#the-one-condition--and-why-it-is-not-safe)
- [`be_typo_user` is a separate risk, not a duplicate](#be_typo_user-is-a-separate-risk-not-a-duplicate)
- [Vhost](#vhost)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend typo3;     # implies cache_turbo_cache_control honor
```

That covers a stock install. **If your site overrides `FE/cookieName`, this is
not enough on its own** — see below, this is not optional reading.

## What the preset matches

| Check | Values |
|---|---|
| Cookie header substrings | `fe_typo_user`, `be_typo_user`, `ADMCMD_prev=` |
| URI prefixes | `/typo3` |
| Query args | `ADMCMD_prev` |

`fe_typo_user` is the frontend login cookie. `be_typo_user` is the backend
login cookie — matched too, and not redundant (see
[below](#be_typo_user-is-a-separate-risk-not-a-duplicate)).

**`/typo3`** is the backend entry point. Unlike Magento, TYPO3 does not
randomise it — it is a stable default across supported versions. It is
configurable through `BE/entryPoint` (`DefaultConfiguration.php:1656`). Put
the deployed backend path in the vhost's original-request map.

**`ADMCMD_prev`** is the workspace-preview key (`WorkspacePreview.php:61`). A
preview link carries it in the query string; TYPO3 then sets it as a cookie
(`:140-142`) for a visitor with **no login at all**, and reads it from the query
or the cookie (`:263-265`), rendering unpublished workspace content. TYPO3
marks that response `private, no-store`, so this is defense in depth, with the
same rationale as `be_typo_user`. The cookie is matched as a substring
(`ADMCMD_prev=`), the argument by exact name.

## The one condition — and why it is NOT safe

`FrontendUserAuthentication` sets `$dontSetCookie = true`
(`FrontendUserAuthentication.php:155`), **overriding** the base class default of
`false` (`AbstractUserAuthentication.php:199`). It is flipped back to `false` in
only two places, both on the login path: `createUserSession()` (`:242`) and
`regenerateSessionId()` (`:407`), gated by `shallSetSessionCookie()` (`:344`).
So an anonymous visitor reading public pages is issued **no cookie at all** —
upstream chose this specifically to make the frontend cacheable, and it is why
this preset is worth shipping: good hit rate on the common case.

**This is the same lazy-session shape as [kirby](kirby.md#the-one-condition--and-why-its-safe)
and [wagtail](wagtail.md) — but the failure direction here is the OPPOSITE, and
that asymmetry is the single most important thing on this page.**

The cookie **name** is admin-overridable, not a hard literal.
`FrontendUserAuthentication::getCookieName()` (`:167`) reads
`$GLOBALS['TYPO3_CONF_VARS']['FE']['cookieName']`, falling back to
`'fe_typo_user'` only if that is empty. This is **not** a per-install hash like
Drupal's `SESS<hash>` — it is a plain overridable default, and overriding it is
rare. But:

> **If a site sets `FE/cookieName`, this preset silently loses the match — and
> a lost match on a bypass rule means logged-in pages get cached and served to
> strangers.** Unlike kirby's `csrf()` condition or wagtail's guest-session
> condition, which fail toward a needless *bypass* (a lost hit, never a leak),
> a renamed TYPO3 frontend cookie fails toward exactly the opposite: the
> *cache* keeps working, the *safety check* silently stops. **This preset fails
> UNSAFE on that one condition. Every other conditional preset in this
> registry fails safe. This is the exception — treat it as such.**

If you set `FE/cookieName`, you **must** add your own bypass **and** a matching
`cache_turbo_no_store`:

```nginx
cache_turbo_bypass   $cookie_<your_cookie_name>;
cache_turbo_no_store $cookie_<your_cookie_name>;   # bypass alone still STORES
```

**Both lines, not just the first.** `cache_turbo_bypass` only skips the cache
*lookup* — the logged-in response still goes through the store path and can be
written under the shared key, where the next anonymous visitor gets it.
`cache_turbo_no_store` is the half that prevents storing. A bypass on its own is
not the remediation for the unsafe case above; the pair is.

Verify which name your install actually uses before going live:

```bash
grep -r "cookieName" typo3conf/ config/ 2>/dev/null
```

## `be_typo_user` is a separate risk, not a duplicate

`be_typo_user` is **not** redundant with the frontend cookie. An editor
previewing the frontend, or any backend user hitting a frontend page, carries
**only** the BE cookie — no `fe_typo_user` at all. TYPO3 renders hidden or
scheduled records and preview versions of content for such a user. Caching that
response would publish **unpublished content** to the next anonymous visitor.
This is the same class of hazard as XenForo's `xf_session_admin` — a separate
cookie, separate session table, independent lifetime from the primary session,
and it must be matched independently rather than assumed covered by the
frontend rule.

The backend cookie name is **also configurable**
(`$GLOBALS['TYPO3_CONF_VARS']['BE']['cookieName']`,
`BackendUserAuthentication.php:1872-1875`, default in
`DefaultConfiguration.php:1679`). An install that sets `BE/cookieName` adds its
own `cache_turbo_bypass $cookie_<your_name>;` and
`cache_turbo_no_store $cookie_<your_name>;`, exactly as for `FE/cookieName`.

## Vhost

The PHP handler uses the original request to keep these routes outside the
cache after `try_files`. Use the deployed backend path, including any mount
prefix.
See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $typo3_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:typo3)(?:[/?]|$) 1;
    }

    upstream fastcgi_backend { server unix:/run/php/php-fpm.sock; }

    server {
        listen 443 ssl http2;
        server_name example.com;
        root /var/www/typo3/public;

        location / {
            try_files $uri /index.php$is_args$args;
        }

        location ~ \.php$ {
            cache_turbo         ct;
            cache_turbo_backend typo3;    # implies cache_control honor
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $typo3_private_route;
            cache_turbo_no_store      $typo3_private_route;
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;

            cache_turbo_valid   60s;
            cache_turbo_valid   404 410 1m;
            cache_turbo_preset  balanced;

            include        fastcgi_params;
            fastcgi_param  SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass   fastcgi_backend;
        }

        # Only if you override FE/cookieName -- see "The one condition" above.
        # Add these two lines INSIDE the `~ \.php$` location above; do not add a
        # second `~ \.php$` block. nginx takes the first regex location that
        # matches, so a second one never runs.
        #
        #     cache_turbo_bypass   $cookie_your_renamed_cookie;
        #     cache_turbo_no_store $cookie_your_renamed_cookie;

        location = /_cache {
            cache_turbo_admin on;
            allow 127.0.0.1;
            deny  all;
        }
    }
}
```

## Checking it works

> Use **GET**, not `curl -sI`. A `HEAD` response is never stored, so `-I`
> reports `MISS` forever on a perfectly working cache.

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

```bash
# anonymous page: MISS then HIT
curl -s -o /dev/null -D- https://example.com/some-page | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://example.com/some-page | grep -i x-cache-turbo

# backend entry point: BYPASS
curl -s -o /dev/null -D- https://example.com/typo3 | grep -i x-cache-turbo

# logged-in frontend user must never be served from cache
curl -s -o /dev/null -D- -H 'Cookie: fe_typo_user=abc' https://example.com/some-page \
    | grep -i x-cache-turbo          # BYPASS

# backend-only session hitting a frontend page must also bypass
curl -s -o /dev/null -D- -H 'Cookie: be_typo_user=abc' https://example.com/some-page \
    | grep -i x-cache-turbo          # BYPASS

# THE OVERRIDE CHECK -- do this once per install, not just once ever.
# If FE/cookieName is set, this MUST show your renamed cookie, not fe_typo_user.
grep -r "cookieName" typo3conf/ config/ 2>/dev/null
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

## Gotchas

- **The renamed-cookie case is the whole risk on this page.** See
  [above](#the-one-condition--and-why-it-is-not-safe) — this preset fails
  unsafe, not safe, if `FE/cookieName` is overridden and you do not add your own
  `cache_turbo_bypass` **plus** `cache_turbo_no_store` on the same cookie. The
  bypass alone does not stop the logged-in response from being stored.
- **`be_typo_user` guards preview/editor traffic on frontend URLs** — do not
  remove it from the preset thinking it only matters on `/typo3`. See
  [above](#be_typo_user-is-a-separate-risk-not-a-duplicate).
- **`/typo3` has no trailing slash in the preset but matches on a path-segment
  boundary** — it matches `/typo3`, `/typo3/`, `/typo3/module/...` but not an
  unrelated segment merely sharing the letters, such as `/typo3-migration`
  (which caches normally). The rule is: the prefix is anchored at byte 0 of the
  URI, and after it the URL must end or continue with `/` **or `.`** (so
  `/typo3.php` matches too). Anchoring at byte 0 also means a TYPO3 installed
  under a subdirectory gets no URI-rule coverage at all — see the note on
  subdirectory installs in [frameworks.md](frameworks.md).
- **Don't set `cache_turbo_cache_control ignore`.** It overrides the `honor`
  that `cache_turbo_backend` implies.
- **`Set-Cookie` responses are never stored** and `Authorization` requests are
  never cached, regardless of preset. Those floors hold independently of the
  cookie-name risk above — they still catch the response that *sets* a renamed
  cookie for the first time, they just cannot catch a *subsequent* request that
  already carries it under a name the preset does not know.

## PHP settings / gotchas

TYPO3-specific tuning that affects what this preset sees. None of it changes the
directives above — it changes what TYPO3 emits and how well the `honor` mode the
preset already implies can do its job.

- **`config.sendCacheHeaders = 1` is the recommended integration point.** With it
  set, TYPO3 emits real reverse-proxy-friendly response headers for a fully
  cacheable anonymous page — `Expires`, `ETag`, `Cache-Control: max-age=…`,
  `Pragma: public` — and, for a non-cacheable response, `Cache-Control: private,
  no-store`. Because `cache_turbo_backend typo3` implies
  `cache_turbo_cache_control honor`, the preset reads those headers and does the
  right thing without a second source of truth: it caches what TYPO3 declares
  cacheable and bypasses what TYPO3 declares private. This is TYPO3's own
  supported path for front-proxy caching, so lean on it rather than fighting it.
- **`config.sendCacheHeadersForSharedCaches` (TYPO3 13.3+) is the proxy-aware
  variant.** In `auto` mode TYPO3 detects a reverse proxy and switches the cacheable
  header to `Cache-Control: max-age=0, s-maxage=86400` — `s-maxage` for the shared
  cache (this layer), `max-age=0` for the browser. `honor` mode reads `s-maxage`,
  so a page marked shared-cacheable is still stored here while browsers are told
  not to hold it. `force` skips proxy detection for a same-host cache. (Introduced
  in [Changelog 13.3, Feature #104914](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/13.3/Feature-104914-UpdatedHTTPHeadersForFrontendRenderingAndNewTypoScriptSettingForProxies.html).)
- **`fe_typo_user` is only set once a frontend session actually starts** — see
  [The one condition](#the-one-condition--and-why-it-is-not-safe). An anonymous
  reader carries no cookie, so anon traffic stays cacheable; this is the whole
  reason the preset is worth shipping. Nothing to configure, but it is the
  invariant the whole page rests on.
- **A page containing a `USER_INT`/`COA_INT` object is not cacheable and TYPO3
  says so — respect it.** These are TYPO3's non-cacheable content objects (login
  forms, per-user greetings): the page's cached shell carries HTML-comment
  placeholders that TYPO3 re-renders on every request. With `sendCacheHeaders`
  on, such a page emits `no-store`, and `honor` mode will not store it. Do not
  try to force-cache a page that TYPO3 refused to cache — you would freeze the
  dynamic hole.
- **`no_cache` / `config.no_cache`.** A `?no_cache=1` request (or `config.no_cache
  = 1`) tells TYPO3 to neither read from nor write to its own page cache, and it
  renders everything per request — a DoS surface. It also suppresses the cacheable
  headers, so `honor` mode bypasses it correctly, but the upstream cost is still
  paid. Set `$GLOBALS['TYPO3_CONF_VARS']['FE']['disableNoCacheParameter'] = true`
  in production so a hostile query arg cannot strip caching wholesale.
- **opcache: TYPO3 strongly recommends it** — keep `opcache.enable=1` with a
  generous `opcache.memory_consumption` (128–256M) and
  `opcache.max_accelerated_files` high enough for TYPO3 plus extensions
  (`opcache.max_accelerated_files=16000`+). This is the upstream floor speed on
  every MISS the nginx layer can't serve; on cache MISS it is what you fall back to.
- **`memory_limit` for the Install Tool / Extension Manager.** Composer-mode
  installs, the Install Tool, and extension (de)activation are the memory-hungry
  operations, not steady-state frontend rendering; TYPO3 recommends at least
  `memory_limit = 256M` (512M is safer for the backend/install paths). The cached
  frontend never touches this.
- **`max_execution_time` for the Scheduler and cache warm-up.** Long-running CLI
  tasks (Scheduler, `cache:warmup`, reference-index updates) run outside
  PHP-FPM's request timeout, but if you warm the cache over HTTP or run
  long backend jobs, raise `max_execution_time` (240s+) for those FPM pools or
  they die mid-run. Frontend requests should stay on a short timeout.
- **TYPO3's own caches sit under this layer, not beside it.** `cache_pages` (the
  page-content cache, in the DB by default) and everything under `typo3temp/` are
  TYPO3's *internal* caches — the fast MISS path, not a replacement for this
  cache. Point the core caches at Redis/Memcached for a faster MISS; the nginx
  layer still owns the anonymous full-page HIT that never reaches PHP at all. The
  two are complementary — do not disable one expecting the other to cover it.

## See also

- [`docs/kirby.md`](kirby.md) — the other lazy-session preset, but fails SAFE (contrast)
- [`docs/wagtail.md`](wagtail.md) — same shape again, also fails safe
- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/README.md`](README.md) — all presets
