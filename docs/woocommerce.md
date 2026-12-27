# WooCommerce + cache-turbo

_Last researched: 2026-07-18_

Caching a WooCommerce store. This is the highest-stakes preset in the set — a
mis-cached cart or checkout page leaks one customer's basket (or address) to the
next visitor. Read the [gotchas](#gotchas) before going live.

- [The short version](#the-short-version)
- [What the preset skips](#what-the-preset-skips)
- [The cart-cookie problem](#the-cart-cookie-problem)
- [Vhost](#vhost)
- [Vhost + Redis L2](#vhost--redis-l2)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

WooCommerce is an **add-on** to WordPress, and so is its preset. Naming it is
enough — `woocommerce` **implies** `wordpress`:

```nginx
cache_turbo         ct;
cache_turbo_backend woocommerce;
```

The WooCommerce preset only adds the shop surfaces (`/cart`, `/checkout`, the
cart cookies, `wc-ajax`); it does not repeat the WordPress ones. So naming it
automatically enables the `wordpress` preset too, and `/wp-admin/` and
`wordpress_logged_in_*` are skipped without you spelling `wordpress` out.
Writing `cache_turbo_backend wordpress woocommerce;` is equivalent and still
valid — the implication is idempotent — so existing stacked configs keep working.

(This implication is why the old `generic`/`auto` union was removed and not
resurrected: `auto` *looked* like a safe one-word default but silently enabled
NO rules on a Drupal or Joomla site. A per-preset implication is the honest
version of the same convenience — it only adds the base an add-on genuinely
depends on. Both `generic`/`auto` spellings remain a config error that names the
replacement.)

## What the preset skips

| Check | Values |
|---|---|
| URI prefixes | `/cart`, `/checkout`, `/my-account` — **English defaults only**, see below |
| Query args | `wc-ajax` |
| Cookie header substrings | `woocommerce_items_in_cart`, `woocommerce_cart_hash`, `wp_woocommerce_session_` |

Plus everything the `wordpress` preset skips — always, because `woocommerce`
implies `wordpress`.

## The cart-cookie problem

This is the bit that catches people, and it's worth understanding rather than
copying.

A WooCommerce visitor is **anonymous until they add something to the cart.**
Before that, they have no cart cookie, and every page — including the product
pages and the shop archive — is genuinely shared and cacheable. That's most of
your traffic and where all the win is.

The moment they add to the cart, WooCommerce sets `woocommerce_items_in_cart` and
`woocommerce_cart_hash`. From then on **every page they load is different**,
because the theme renders a cart widget ("3 items — €42") into the header of
every page. So the preset bypasses on those cookies *globally*, not just on
`/cart` — a shopper with a full basket gets no cached pages at all.

That is correct, and it is also why a busy store's hit rate is lower than a
blog's. The alternative — caching the page and letting the cart widget be wrong —
means showing customer A's basket count to customer B. Don't.

**If you want cached pages for shoppers with a basket**, the fix is not in nginx:
make the cart widget load client-side (a small `fetch` to a `/wp-json/` cart
endpoint, or WooCommerce's own cart fragments AJAX), so the *page* HTML is
identical for everyone and only the widget differs. Then the cart cookies stop
mattering for the page cache and you can narrow the bypass to the cart/checkout
URIs only:

```nginx
# ONLY if your theme renders no per-user state into shared pages.
# Verify with a diff of the anonymous vs. basket-holding HTML before doing this.
cache_turbo_backend  wordpress;              # skip the woocommerce cookie bypass
cache_turbo_bypass   $woo_dynamic;           # keep the URI bypass
cache_turbo_no_store $woo_dynamic;           # bypass alone still STORES
```

with, in `http`:

```nginx
map $uri $woo_dynamic {
    default                             "";
    "~^/(cart|checkout|my-account)"     "1";
}
```

Do **not** do this on a stock theme. Check first: load a product page anonymously,
add an item, load it again, and diff the HTML. If anything differs outside the
cart widget, keep the cookie bypass.

## Vhost

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    # $cookie_NAME is an EXACT-name lookup, and WordPress suffixes its cookie
    # names with an md5 of the site URL. $cookie_wordpress_logged_in_ is
    # therefore ALWAYS empty -- match the prefix out of the raw Cookie header
    # instead.
    map $http_cookie $wp_logged_in {
        default                                        0;
        "~*(^|;\s*)wordpress_logged_in_[0-9a-f]{32}="   1;
    }

    map $http_cookie $wc_session {
        default                                          0;
        "~*(^|;\s*)wp_woocommerce_session_[0-9a-f]{32}=" 1;
    }

    # The preset sees /index.php after try_files. Preserve its clean-route tier
    # against the original request URL; replace these slugs on translated shops.
    map $request_uri $wc_private_route {
        default                                  0;
        ~^/(?:cart|checkout|my-account)(?:[/?]|$) 1;
    }

    server {
        listen 443 ssl http2;
        server_name shop.example.com;
        root /var/www/wordpress;
        index index.php;

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       woocommerce;  # implies wordpress
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;
            cache_turbo_bypass        $wc_private_route;
            cache_turbo_no_store      $wc_private_route;

            cache_turbo_valid         60s;
            cache_turbo_valid         404 410 1m;
            cache_turbo_preset        balanced;

            # Belt and braces on top of the preset: three independent floors.
            cache_turbo_no_store      $cookie_woocommerce_items_in_cart;
            cache_turbo_no_store      $wc_session;
            cache_turbo_no_store      $wp_logged_in;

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

## Vhost + Redis L2

In `http`, as for WordPress:

```nginx
cache_turbo_redis redis://10.0.0.5:6379/0 prefix=shop: timeout=250ms
                  keepalive=32 keepalive_timeout=60s;
```

> On a store this matters more than usual: **give it its own Redis DB**. Woo's
> sessions often live in Redis too, and a `?all=1` page-cache purge that also
> drops `wp_woocommerce_session_*` logs every shopper out of their basket.

## Checking it works

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

```bash
# anonymous product page: MISS then HIT
curl -s -o /dev/null -D- https://shop.example.com/product/widget/ \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://shop.example.com/product/widget/ \
    | grep -i x-cache-turbo   # HIT

# these must ALWAYS be BYPASS — check every one before launch
curl -s -o /dev/null -D- https://shop.example.com/cart/ \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://shop.example.com/checkout/ \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://shop.example.com/my-account/ \
    | grep -i x-cache-turbo

# a shopper with a basket: BYPASS on *every* page, not just /cart
curl -s -o /dev/null -D- -H 'Cookie: woocommerce_items_in_cart=1' \
     https://shop.example.com/product/widget/ | grep -i x-cache-turbo       # BYPASS
```

The last one is the important test. If a request carrying
`woocommerce_items_in_cart` returns `HIT` on a *product* page, your cart widget is
about to be wrong for somebody.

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

- **`woocommerce` implies `wordpress`.** Naming it alone enables the WordPress
  rules too (resolved at config parse), so `/wp-admin/` and `wordpress_logged_in_*`
  are skipped. `cache_turbo_backend woocommerce;` is safe; the explicit
  `cache_turbo_backend wordpress woocommerce;` is equivalent.
- **The URI prefixes are matched from the site root on a path-segment boundary.**
  `/cart` covers `/cart`, `/cart/`, and `/cart.html` — but NOT a different segment
  that merely shares the letters, such as `/cart-accessories/` (which caches
  normally). The rule is: after the prefix the URL must end or continue with `/` or
  `.`. So a product whose slug starts with `cart` is safe unless the next character
  is a boundary.
- **On a non-English store these three prefixes match NOTHING, out of the box.**
  This is not admin drift you can avoid by being careful — it is WooCommerce's
  shipped behaviour. `WC_Install::create_pages()` declares the slugs as
  *translatable* strings (`_x( 'cart', 'Page slug', 'woocommerce' )`) and wraps
  page creation in `wc_switch_to_site_locale()` so that "pages are created in the
  correct language". A German store gets `/warenkorb`, `/kasse`, `/mein-konto` at
  install time. An admin can rename them afterwards, and the
  `woocommerce_create_pages` filter can replace the set outright.

  **Do not treat the URI tier as the guard here.** It is a convenience for the
  default-locale majority. What holds on a translated store is the cookie tier
  plus the implied `wordpress` preset. That implication is what makes this safe:
  before it existed, `cache_turbo_backend woocommerce;` used **alone** on a
  translated store served a logged-in customer with an *empty* cart — no Woo
  cookie, no URI match, no `wordpress` preset — a cached `/mein-konto`. Naming
  `woocommerce` now enables the WordPress login-cookie rule automatically, so that
  request is caught by the login cookie even when the locale slug is not.

  Locale slugs are deliberately not enumerated in the preset (the set is
  unbounded). Put the actual slugs in the vhost's `$request_uri` map:

  ```nginx
  map $request_uri $wc_private_route {
      default                                        0;
      ~^/(?:warenkorb|kasse|mein-konto)(?:[/?]|$)    1;
  }

  # In the cache-enabled PHP location:
  cache_turbo_bypass   $wc_private_route;
  cache_turbo_no_store $wc_private_route;
  ```

- **A store on a subdirectory** shifts these URIs (`/fr/panier`), and the preset
  will not match them. Add a `map`-driven
  `cache_turbo_bypass` — plus a matching `cache_turbo_no_store`, since the
  bypass only skips the lookup — for the translated paths; the *cookie* half of the preset
  is path-independent and keeps protecting you regardless.
- **Cart fragments — the preset now covers this, and it is the reason the arg rule
  exists.** WooCommerce refreshes the cart widget over AJAX, and its endpoints have
  **no path of their own**: `get_endpoint()` builds `currentpageurl?wc-ajax=name`,
  so a fragment call is a request to an *ordinary, cacheable page URL* —
  `/?wc-ajax=get_refreshed_fragments` is a request to your **home page**. None of
  `/cart`, `/checkout` or `/my-account` match it. The response body is that
  shopper's basket, and a cached fragment is a leaked basket served to every
  subsequent visitor. The `wc-ajax` arg rule is what closes this; it is the one
  WooCommerce leak path that no URI rule can reach.
- **Prices per customer role** (wholesale plugins, tax by geography) make product
  pages *not* shared even for anonymous visitors. If you run one of those, the
  page cache needs the role/region in the key, or it needs to be off. This preset
  will not save you.
- **`Set-Cookie` responses are never stored** regardless of preset — Woo sets
  cookies liberally, which is a large part of why store hit rates look low.

## PHP settings / gotchas

These are WooCommerce-specific PHP/PHP-FPM concerns that sit alongside the cache
config — none of them change the directives above, but each one bites a store in
a way it does not bite a plain WordPress blog.

- **`wp_woocommerce_session_*` is not a PHP native session.** WooCommerce stores
  its cart/customer session in the database (the `wp_woocommerce_sessions` table)
  or in the object cache when one is present — it does *not* use `$_SESSION` or
  the PHP `session.*` machinery. That means there is no `session.save_path` /
  `session.gc` tuning to do here, and it is why the session survives across
  PHP-FPM workers. What matters for the page cache is unchanged: the
  `wp_woocommerce_session_*` cookie is a **per-user** cookie and must bypass the
  page cache exactly like a login cookie — the preset already skips on the
  `wp_woocommerce_session_` substring, and the `cache_turbo_no_store $wc_session`
  floor in the vhost above is the belt to that braces. Note that floor has to go
  through the `$wc_session` **map** — the cookie's wire name is
  `wp_woocommerce_session_<md5>`, and nginx's `$cookie_NAME` is an exact-name
  lookup, so a bare `$cookie_wp_woocommerce_session_` is always empty and buys
  you nothing. Do not be tempted to treat it as "just a WordPress cookie".

- **OPcache file-count ceiling.** WooCommerce core alone is thousands of PHP
  files, and a real store stacks a dozen or more extensions on top; the total
  easily exceeds the stock `opcache.max_accelerated_files` (default 10000). Once
  the interned-file table fills, OPcache silently evicts and recompiles on almost
  every request, and PHP-FPM CPU climbs for no visible reason. Raise
  `opcache.max_accelerated_files` (a prime above your real file count — e.g.
  `50021`) and give `opcache.memory_consumption` room (256M+) to match. This is
  a WooCommerce problem specifically because of the extension file count, not a
  generic PHP tweak.

- **`memory_limit` for large catalogs.** A big product catalog, variable products
  with many variations, and the WooCommerce admin's product/order list tables push
  peak memory well past a blog's needs. WooCommerce's own baseline recommendation
  is 256M (`WP_MEMORY_LIMIT`), and imports/exports want more. An under-set
  `memory_limit` shows up as white-screen fatals on the shop/admin side, not as a
  cache miss — the page cache will happily serve the last good copy while the
  origin is broken, which can mask the problem.

- **`max_execution_time` for bulk admin actions.** Bulk product edits, order-status
  batch actions, and CSV product import/export can run long. These are `/wp-admin/`
  and REST/CLI surfaces — never cached — so this does not touch the preset, but a
  store that times out mid-bulk-action on the default 30s is a WooCommerce-specific
  failure worth raising (or better, run imports over WP-CLI where the CLI SAPI has
  no time limit).

- **HPOS (High-Performance Order Storage) has no page-cache impact — note it
  anyway.** HPOS moves orders out of `wp_posts`/`wp_postmeta` into dedicated
  `wc_orders*` tables. It changes nothing about which URLs or cookies are
  cacheable — orders live behind `/my-account` and `/checkout`, which are already
  bypassed — so no directive changes when you enable it. It is called out here
  only so nobody goes hunting for a cache implication that does not exist.

- **Action Scheduler cron load.** WooCommerce schedules a large amount of
  background work (emails, webhooks, subscription renewals, cleanup) through
  Action Scheduler, which drains its queue via WP-Cron on front-end requests by
  default. On a store with default WP-Cron, that queue runs inside a normal
  page load and competes with PHP-FPM workers serving shoppers. Because the page
  cache absorbs most anonymous front-end hits, WP-Cron can fire *less* often (fewer
  uncached PHP hits to piggyback on), letting the queue back up. Move Action
  Scheduler to a real system cron (`DISABLE_WP_CRON` + a `wp cron event run`
  / `wp action-scheduler run` invocation) so queue drain does not depend on cache
  misses — this is the standard WooCommerce-under-full-page-cache pairing.

## See also

- [`wordpress.md`](wordpress.md) — the base preset implied by `woocommerce`
- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/README.md`](README.md) — all presets
