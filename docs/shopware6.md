# Shopware 6 + cache-turbo

_Last researched: 2026-07-26_

Caching a Shopware 6 (6.4–6.7, and 6.8 on trunk) storefront. **Same engine as
[magento](magento.md)** — Shopware ships its own Varnish VCL and value-keys the
one cookie that VCL keys on, exactly the way upstream does. This preset **is**
that VCL, translated, with **one deliberate and important deviation**: it keys on
`sw-cache-hash` *alone* — the 6.8-shaped behaviour — where the shipping 6.7 VCL
additionally falls back to hashing `sw-currency` and passes a hit whose
`sw-invalidation-states` matches the client's `sw-states` (see
[Gotchas](#gotchas)).

- [The short version](#the-short-version)
- [`sw-cache-hash`: value-keyed, never bypassed](#sw-cache-hash-value-keyed-never-bypassed)
- [Cookies that must NOT bypass](#cookies-that-must-not-bypass)
- [Vhost](#vhost)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend shopware6;    # implies cache_turbo_cache_control honor
```

That is the preset portion. The PHP front-controller vhost still needs the
original-URL key and private-route map shown below; the vary cookie itself is
handled natively and needs no cookie `map`.

## `sw-cache-hash`: value-keyed, never bypassed

| Check | Values |
|---|---|
| URI prefixes | `/account`, `/checkout`, `/admin`, `/api`, `/store-api` |
| Query args | — |
| Key cookies (value folded into cache key) | `sw-cache-hash` |
| Cookie value predicates (bypass) | `sw-cache-hash` equals `not-cacheable` |
| Request headers (bypass on presence; satisfy `Vary`) | `sw-access-key`, `sw-language-id`, `sw-currency-id`, `sw-include-seo-urls`, `sw-cache-hash` |

The one exception to "never bypassed" is the literal value `not-cacheable`: Shopware
sets it (for example for pending flash messages) to mean "bypass the cache for
further requests", so that visitor skips the cache instead of sharing one bucket.
Every other value stays keyed.

> **Subdirectory installs.** The URI prefixes above are root-relative literals
> matched from byte 0 of `r->uri`, so an install mounted under a subdirectory
> (`/shop/`, `/forum/`, …) matches **none** of them — the admin surface
> included. Declare the mount with `cache_turbo_backend_prefix /shop/;` and the
> preset URI tier is compared against the rebased path. Scoping the nginx
> `location` does **not** substitute: it routes requests, it does not rewrite
> `r->uri`. See [frameworks.md](frameworks.md).
>
> **On this vhost that is necessary but NOT sufficient.** The `try_files` flow
> below internally redirects to `/index.php`, so by the time the module runs
> `$uri` is *already* `/index.php` — there is no mounted path left to rebase and
> the preset URI tier cannot fire, prefix or no prefix. The `$request_uri` map
> and the `cache_turbo_bypass`/`cache_turbo_no_store` pair further down stay
> **required** for the private Shopware routes; see the comment at the `map`.

**Matched cookie: exact name `sw-cache-hash`.** It is a **segment fingerprint**,
not an identity, and it is folded into the cache key, not used as a bypass.
`CacheHeadersService::buildCacheHash()` (`CacheHeadersService.php:104`; line
numbers here are from the **shipping** `v6.7.12.1`, and are identical on `trunk`)
folds
`{rule_ids, version_id, currency_id, tax_state, logged_in_state}` into the hash,
where `logged_in_state` is literally the string `'logged-in'` or `'not-logged-in'`
— the login bit lives *inside* the hash **value**, not in whether the cookie is
present. Shopware's own Varnish config does the identical thing:

```vcl
hash_data("+context=" + cookie.get("sw-cache-hash"));
```

(`shopware/varnish-shopware`, `default.vcl`)

**Why a bypass would be wrong.** `isCacheHashRequired()`
(`CacheHeadersService.php:125`) returns true for a **logged-in customer OR a
guest with a filled cart OR a guest on a non-default currency**. Bypassing on
cookie presence would send cart-holding *guests* and non-default-currency
*guests* to the origin for nothing — their private data is never in the cached
HTML; Shopware fetches the cart client-side, same as Magento's private-content
sections. This is exactly the mistake that was removed from the `magento`
preset in PR #28, and it would be the same mistake here on day one.

**Lazy, aggressively so.** When the hash is not required, `applyCacheHash()`
(`CacheHeadersService.php:54`, `removeCookie`/`clearCookie` at `:64`–`:65`)
does not merely omit the cookie — it **deletes a
stale one** (`removeCookie` + `clearCookie`). A default anonymous visitor is
therefore guaranteed cookieless, so the anonymous bucket is the common case and
hit rate is good.

**`sw-states` is deliberately NOT matched — matching it would be a leak on a
future shop.** It **is being removed in 6.8**, which Shopware now
[plans for 2027](https://www.shopware.com/en/news/next-major-version-6-8-planned-for-2027/).
The latest shipping line is 6.7; 6.8 exists only on `trunk`, so everything
in this paragraph is *forthcoming* behaviour, not something you can observe on
a shop today. `UPGRADE-6.8.md` on `trunk` says:

> *"Removed `sw-states` and `sw-currency` cache cookie handling, which means by
> default the HTTP-Cache is also active for logged in customers or when the cart
> is filled. Due to the rework of the contained rules in the cache hash (see
> above), this becomes efficiently possible. The complete caching behaviour is
> now controlled by the `sw-cache-hash` cookie."*

That middle clause matters and is easy to skip: on 6.8 the HTTP cache is
**active for logged-in customers and cart-filled sessions**, where 6.7's VCL
passed them at `vcl_hit`. It is safe because their state is inside the
`sw-cache-hash` value, which this preset keys on — but it means more of your
traffic becomes cacheable, not less, when a shop upgrades.

On `trunk`, `HttpCacheKeyGenerator::SYSTEM_STATE_COOKIE` carries an
`@deprecated tag:v6.8.0` and `CacheResponseSubscriber` gates that whole code path
off under `Feature::isActive('v6.8.0.0')`. A preset keyed on `sw-states` alone
would therefore silently stop firing the moment a shop upgrades to 6.8 — the
classic "matcher stops matching ⇒ logged-in pages get cached" failure.
`sw-cache-hash` is the one cookie that spans 6.4 through 6.8 unbroken.

> **⚠️ Do not write `$cookie_sw_cache_hash`.** It looks right and it **silently
> never matches**. `HttpCacheKeyGenerator::CONTEXT_CACHE_COOKIE = 'sw-cache-hash'`
> (`:27`) is hyphenated, and nginx does not translate `-` to `_` for cookie names
> (unlike request headers, where `$http_x_forwarded_for` works). This is exactly
> why the preset parses the raw `Cookie:` header itself instead of relying on
> nginx's `$cookie_` variables — no `map` workaround is needed, or possible to
> get right by hand. Same note as [magento](magento.md#x-magento-vary-value-keyed-not-bypassed).

## Cookies that must NOT bypass

| Cookie | Why it is not a bypass |
|---|---|
| `sw-states` | Being removed in 6.8 (planned for 2027; currently `trunk` — see above) — matching it stops firing silently on an upgraded shop. `sw-cache-hash` already carries everything it used to. |
| `sw-currency` | Same forthcoming removal, same reason — already folded into `sw-cache-hash` (6.7's VCL still hashes it as a fallback; this preset does not — see [Gotchas](#gotchas)). |
| `sw-context-token` | Set for **every** visitor, guest included — it identifies the sales-channel context, not a login. Bypassing on it zeroes your storefront hit rate. It is, however, why `/store-api` is bypassed by URI below (see [Gotchas](#gotchas)). |

## Vhost

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 512m;

    upstream fastcgi_backend { server unix:/run/php/php-fpm.sock; }

    # The preset's URI rules match $uri, which try_files has already rewritten
    # to /index.php by the time the module runs, so the preset's uris[] can
    # never fire on a Shopware vhost. Gate the private surfaces on $request_uri
    # instead -- the ORIGINAL request line, which an internal redirect does not
    # touch -- and apply the result inside the .php location below.
    map $request_uri $shopware_private {
        default                                    0;
        "~^/(account|checkout|admin|api)([/?]|$)"  1;
    }

    server {
        listen 443 ssl http2;
        server_name shop.example.com;
        root /var/www/shopware/public;

        location / {
            try_files $uri /index.php$is_args$args;
        }

        location ~ ^/index\.php$ {
            cache_turbo               ct;
            cache_turbo_backend       shopware6;  # implies cache_control honor
                                                    # and value-keys sw-cache-hash

            # try_files has rewritten $uri to /index.php. The configured default
            # key uses $uri, so it would collapse the WHOLE storefront onto one
            # entry. $request_uri preserves the original request line.
            cache_turbo_key           $host$request_uri;
            cache_turbo_valid         300s;
            cache_turbo_valid         404 410 1m;
            cache_turbo_preset        balanced;

            # Account / cart / admin / Store-API: never serve from cache, and
            # never store either. Both directives are required -- bypass alone
            # still stores, which would write a logged-in customer's page into
            # the zone under the original URL.
            #
            # Do NOT try to do this with `location ^~ /account { cache_turbo
            # off; }` instead. try_files internally redirects to /index.php,
            # nginx then re-runs the location search, and THIS block's config is
            # what governs the response -- the `cache_turbo off` set in the
            # /account block is discarded before the module ever runs.
            cache_turbo_bypass        $shopware_private;
            cache_turbo_no_store      $shopware_private;

            fastcgi_pass   fastcgi_backend;
            fastcgi_param  SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
            fastcgi_param  DOCUMENT_ROOT $realpath_root;
            include        fastcgi_params;
        }

        # Theme + media assets are served straight off disk.
        location ~* ^/(media|theme|bundles)/ {
            cache_turbo off;
            expires max;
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
# anonymous storefront page: MISS then HIT.
curl -s -o /dev/null -D- https://shop.example.com/some-category \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://shop.example.com/some-category \
    | grep -i x-cache-turbo   # HIT

# account / checkout / admin / api: BYPASS
curl -s -o /dev/null -D- https://shop.example.com/account \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://shop.example.com/checkout/confirm \
    | grep -i x-cache-turbo

# THE HIT-RATE CHECK. A default anonymous visitor gets NO sw-cache-hash cookie
# (it is actively deleted if stale) -- must still be a HIT.
curl -s -o /dev/null -D- https://shop.example.com/some-category \
    | grep -i x-cache-turbo   # HIT, no cookie needed

# THE SEGMENTATION CHECK. Two different hash values must land in two different
# entries -- neither a HIT off the other's warm-up.
curl -s -o /dev/null -D- -H 'Cookie: sw-cache-hash=9f2a4c1e' \
     https://shop.example.com/some-category | grep -i x-cache-turbo   # MISS (first time)
curl -s -o /dev/null -D- -H 'Cookie: sw-cache-hash=9f2a4c1e' \
     https://shop.example.com/some-category | grep -i x-cache-turbo   # HIT (own segment)
curl -s -o /dev/null -D- -H 'Cookie: sw-cache-hash=deadbeef' \
     https://shop.example.com/some-category | grep -i x-cache-turbo   # MISS (different segment)
```

Run both checks before you go live. Note the module never stores `HEAD`
responses, so a `curl -sI` HEAD request can **never** show a `HIT` here — the
recipes above are deliberately GET (`-s -o /dev/null -D-`), not `-sI`.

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
cache_turbo_valid         300s;
```

This example configures a fresh TTL of `300s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Gotchas

- **`/store-api` is bypassed, not cached, because it is context-sensitive per
  `sw-context-token`** — a per-visitor sales-channel context that must never be
  shared between requests. It is not covered by the `sw-cache-hash` mechanism
  at all; it is a separate API surface.
- **The one deviation from upstream's VCL: `sw-cache-hash` is the *only* thing
  keyed.** Shopware's shipping 6.7 VCL (`shopware/varnish-shopware`,
  `6.7/rootfs/etc/varnish/default.vcl`) does two extra things this preset does
  not: `vcl_hash` falls back to `hash_data("+currency=" + sw-currency)` when
  there is no `sw-cache-hash`, and `vcl_hit` `return (pass)`es a stored object
  whose `sw-invalidation-states` header matches the client's `sw-states`
  (`logged-in` / `cart-filled`). The 6.8 VCL in the same repo has dropped both —
  it hashes `sw-cache-hash` only, which is exactly what this preset does. It is
  deliberate, and it is safe rather than merely convenient: `isCacheHashRequired()`
  already sets `sw-cache-hash` for a logged-in customer, a filled cart *and* a
  non-default currency, so each of those visitors is in its own key bucket on
  6.4–6.7 too. What you lose on <6.8 is Shopware's state-based *invalidation*
  hint, not segregation — keep `cache_turbo_valid` modest there.
- **Shopware 6.7.15+ sends a five-axis `Vary` on every storefront page.**
  `CacheHeadersService::applyCacheHeaders()` adds `Vary: sw-access-key,
  sw-language-id, sw-currency-id, sw-include-seo-urls, sw-cache-hash` to every
  sales-channel response (`CacheHeadersService.php:42-45`,
  `HttpCacheVariantHeaders.php:25-31`, called from
  `CacheResponseSubscriber.php:84-90`). None of these is an axis the module
  can key on, so without the preset's header rows the unknown-axis `Vary` veto
  refused every page. The preset bypasses any request that carries one of
  those five request headers, so every stored and served copy has all five
  absent and the `Vary` is satisfied. A browser sends none of them; a client
  that does gets a different variant at the same URL (a client-sent
  `sw-language-id` or `sw-currency-id` overrides the domain's, and an
  `sw-cache-hash` header outranks the cookie), so it goes to the origin. The
  `sw-cache-hash` _cookie_ is unaffected and stays value-keyed. Any other
  `Vary` axis, `sw-context-token` included, still refuses the store.
- **`/admin` here means Shopware's own administration SPA path**, distinct from
  the storefront. Unlike Magento, Shopware does not randomise this path.
- **Prefer not to set `cache_turbo_cache_control ignore`.** It overrides the
  `honor` that `cache_turbo_backend` implies, so you stop obeying the `no-store`
  Shopware already sends on its private pages, and the URI rules become your only
  defence there. It does **not**, however, weaken the vary-transition race: that
  is guarded by the unconditional "never store a `Set-Cookie` response" floor,
  which is checked *before* and *outside* the `Cache-Control` handling and so
  survives `ignore` (see [magento's writeup](magento.md#the-transition-race)).
  That floor is what stops a guest's first cart-add — the response that *sets*
  `sw-cache-hash` — from poisoning the anonymous bucket.
- **A wide vary key range can grow the cache.** Every distinct `sw-cache-hash`
  value is its own full set of cache entries — logged-in customer groups,
  non-default currencies, active promotion rule sets each fork the key space.
  Size your zone and TTLs with that multiplication in mind, exactly as with
  `magento`.
- **`Set-Cookie` responses are never stored** and `Authorization` requests are
  never cached, regardless of preset.

## PHP settings / gotchas

Shopware 6 is Symfony-based and runs on PHP-FPM; the items below are the ones
that specifically bite a Shopware storefront sitting behind `cache-turbo`.
Generic FPM pool tuning is out of scope.

- **`sw-cache-hash` is the cache-vary key — bank this.** The whole preset rests
  on folding that one cookie's *value* into the cache key (see above). From 6.8
  (unreleased — `trunk`) it becomes the **only** cache cookie: it carries
  logged-in state, tax state, currency, and the matched cache-rule set, and
  `sw-states` / `sw-currency` are dropped. Do not bolt on a `$cookie_`-based
  `map` for login or currency state — it
  already lives inside `sw-cache-hash`, and on today's 6.7 `sw-states=logged-in` was
  only ever a redundant tag for the same bit.

- **Shopware — not cache-turbo — owns invalidation.** Shopware's built-in Symfony
  reverse-proxy cache layer emits `BAN` invalidation requests (config key
  `shopware.http_cache.reverse_proxy`, `ban_method: "BAN"`, optionally
  `use_varnish_xkey`) to a Varnish/Fastly front when an entity changes, sharing
  the same tags as its object cache. cache-turbo has no BAN endpoint, so it
  relies on TTL expiry (`cache_turbo_valid`), not event-driven purge — keep TTLs
  modest and leave Shopware's tag-based invalidation authoritative. If you need
  event-driven storefront purges, that is Varnish/Fastly territory, run in front
  of (or instead of) this preset, not a job this preset does.

- **`SHOPWARE_HTTP_CACHE_ENABLED=1`** in `.env` is what turns on Shopware's HTTP
  cache and the `Cache-Control` / `no-store` headers this preset honors. With it
  off, Shopware stops emitting those headers and the URI rules
  (`/account`, `/checkout`, …) become your only defence on private pages.

- **opcache — size it for Symfony's class count.** Set
  `opcache.memory_consumption` high (256–512 MB) and `opcache.max_accelerated_files`
  to 20000+; Shopware blows past the 10000 default and silently thrashes opcache
  otherwise. On persistent FPM, point `opcache.preload` at
  `<project>/var/cache/opcache-preload.php` (the Symfony preload file Shopware
  generates) with `opcache.preload_user` set to the FPM user, and in production
  run `opcache.validate_timestamps=0` (flush opcache on deploy).

- **`memory_limit` on the CLI is separate from the pool.** `bin/console`
  commands — `theme:compile`, `dal:refresh:index`, `cache:warmup` — routinely
  need 512 MB+ and read the CLI `php.ini`, not the FPM pool. An OOM there can
  leave a half-compiled theme or a stale index that the cache then happily serves.

- **`realpath_cache_size`.** Symfony/Shopware stat a very large file tree; raise
  `realpath_cache_size` to 4096K+ and `realpath_cache_ttl` to ~600s, or the
  filesystem lookups surface as latency on every MISS.

- **`max_execution_time` for indexers and workers.** Message-queue workers
  (`messenger:consume`) and the DAL indexers are long-running — run them from CLI
  (no wall clock) or with an explicit `--time-limit`, never bounded by the web
  pool's `max_execution_time`. A worker killed mid-run backs up the queue, so
  Shopware's invalidations never reach the cache and stale pages linger to TTL.

## See also

- [`docs/magento.md`](magento.md) — the same value-keyed-cookie shape, worked in detail
- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/README.md`](README.md) — all presets
