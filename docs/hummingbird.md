# Hummingbird + cache-turbo

_Last researched: 2026-07-26_

Interop notes for **Hummingbird** (WPMU DEV's
[`hummingbird-performance`](https://wordpress.org/plugins/hummingbird-performance/),
v3.20.0, 100k+ installs) on a site fronted by cache-turbo. This is **not** a new
backend preset — Hummingbird runs on stock WordPress with stock WP auth
cookies, so the existing `wordpress` preset already covers it. This page is
about which of Hummingbird's *own* modules to turn off.

- [The short version](#the-short-version)
- [How Hummingbird's page cache works](#how-hummingbirds-page-cache-works)
- [Cookies: bypass vs key](#cookies-bypass-vs-key)
- [Vhost: page cache only](#vhost-page-cache-only)
- [Multisite note](#multisite-note)
- [Purging on publish](#purging-on-publish)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)
- [See also](#see-also)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend wordpress;
```

Same preset as stock WordPress — see [`wordpress.md`](wordpress.md) for the
full baseline (URI skips, cookie bypasses, key). The only Hummingbird-specific
action is in the plugin's own settings, not in nginx:

- **Turn OFF** Hummingbird's **Page Caching** module — cache-turbo owns the
  page cache now, and running both means every request path writes/reads two
  independent full-page caches (see [Gotchas](#gotchas)).
- **Leave ON** Asset Optimization (minify/combine JS+CSS), Gzip, Browser
  Caching (headers), and CDN. These operate on the *response body and
  headers* PHP produces, not on whether the request reaches PHP at all —
  orthogonal to cache-turbo and complementary to it. A cache-turbo cache HIT
  serves the already-minified, already-gzip'd, CDN-rewritten HTML that PHP
  produced on the MISS that populated it.

## How Hummingbird's page cache works

Hummingbird's Page Caching module is disk-based and PHP-driven, in the same
family as WP Super Cache / WP Fastest Cache: it writes rendered HTML under
`wp-content/wphb-cache/cache/` and decides on each request whether to serve
the cached file or let WordPress render fresh. The mechanism is the **standard
WordPress `advanced-cache.php` drop-in** — exactly like Super Cache/W3TC, not
a database rewrite rule. On activation the plugin copies its
`core/advanced-cache.php` to `wp-content/advanced-cache.php` and adds
`define( 'WP_CACHE', true );` to `wp-config.php` (source:
`core/modules/class-page-cache.php`, the `WP_CACHE`/`advanced-cache.php`
handling around lines 170–382). WordPress core includes that drop-in very
early in `wp-settings.php` when `WP_CACHE` is truthy, and the drop-in's lookup
runs before the main WP load — but it is still a *PHP-layer* cache: every hit
invokes the PHP interpreter to run that lookup, unlike cache-turbo's
nginx-layer HIT which never reaches PHP-FPM at all.

Its cache-key logic checks logged-in state via WP core's
`is_user_logged_in()` (confirmed:
`core/modules/class-page-cache.php:877-878`), falling back to a
`wordpress_logged_in_*` cookie scan when that function is not yet available in
the drop-in. Whether logged-in users are cached at all is a settings toggle
(`cache_logged_in`, off by default).

## Cookies: bypass vs key

Nothing beyond the stock WordPress preset. Hummingbird does **not** set a
session/auth cookie of its own — a grep of the source turns up no `setcookie`
for a `wphb_*` name. Its Page Caching module *does* reference `wphb_cache_*` as
one of the cookie prefixes it folds into its **own** page-cache key (source:
`core/modules/class-page-cache.php:751`, the
`^wp-postpass_|^comment_author_|^wordpress_logged_in_|^wphb_cache_` match), but
that is a vary/bypass trigger for a cookie some other component would have to
set — the plugin never mints one in core, so on a stock install there is no
such cookie to reach cache-turbo. Identity is decided by WP core's
`wordpress_logged_in_*` exactly like every other plugin covered in
[`wordpress.md`](wordpress.md). Nothing to add to `cache_turbo_key` or an extra
bypass rule.

| Cookie | Treatment | Why |
|---|---|---|
| `wordpress_logged_in_*` | **bypass** (stock preset) | authenticated user |
| `wp-postpass_*` | **bypass** (stock preset) | password-protected post reader |
| `comment_author_*` | **bypass** (stock preset) | WP personalises the comment form for them |

No Hummingbird-specific row. If a future Hummingbird release adds a cookie of
its own (e.g. an A/B or CDN-edge cookie), remember `Set-Cookie` responses are
never stored by cache-turbo regardless of preset — that floor covers it even
before anyone updates this doc.

## Vhost: page cache only

Identical to the stock WordPress vhost in [`wordpress.md`](wordpress.md) —
no Hummingbird-specific directive exists because there's nothing to key or
bypass beyond the baseline.

Define the [WordPress private-route map](wordpress.md#vhost-page-cache-only)
in `http` before using this example. Include the private routes used by
your plugins in that map.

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

    server {
        listen 443 ssl http2;
        server_name example.com;
        root /var/www/wordpress;
        index index.php;

        # The purge hook sends PURGE for a page's own URL. Send it straight to
        # the front controller: the $uri/ step below answers 405 for "/".
        if ($request_method = PURGE) {
            rewrite ^ /index.php last;
        }

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       wordpress;
            cache_turbo_bypass        $wp_private_route;
            cache_turbo_no_store      $wp_private_route;
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;

            # PURGE from this host only. Behind a proxy on this host, set up
            # realip first, or every visitor counts as 127.0.0.1.
            cache_turbo_purge         on;
            limit_except GET POST PUT DELETE OPTIONS PATCH {
                allow 127.0.0.1;
                deny  all;
            }

            cache_turbo_valid         60s;
            cache_turbo_valid         404 410 1m;   # negative caching
            cache_turbo_preset        balanced;     # SWR: serve stale while one refresh runs

            # Belt and braces on top of the preset.
            cache_turbo_no_store      $wp_logged_in;

            include                   fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass  unix:/run/php/php-fpm.sock;
        }

        location ~* \.(css|js|png|jpe?g|gif|webp|svg|woff2?)$ {
            cache_turbo off;
            expires 30d;
            access_log off;
            # Hummingbird's Browser Caching module sets its own long-lived
            # Cache-Control/Expires on these same responses — no conflict,
            # both point the same direction.
        }

        location = /_cache {
            cache_turbo_admin ct;
            allow 127.0.0.1;
            deny  all;
        }
    }
}
```

## Multisite note

Hummingbird is a WPMU DEV product and commonly runs on WordPress
Multisite. The vhost's explicit key includes `$host`, so
subdomain-mapped multisite sites (`site2.example.com`) get naturally
separate cache entries with zero extra config. Subdirectory multisite
(`example.com/site2/`) is covered too, since `$request_uri` preserves the site
path — no special-casing needed either way.

## Purging on publish

Use the stock WordPress publish hooks below when Hummingbird's Page Caching
module is off. If you also use Hummingbird's page cache, its documented
`wphb_clear_page_cache` action API accepts an optional page ID. Calling it
without an ID clears Hummingbird's whole page cache. The full-zone hook in
this example runs whenever a caller invokes that API, even with a page ID.

Hummingbird 4.0.3 fires `wphb_clear_cache_url` with a root-relative path for
page purges and without an argument on a whole-cache clear. The per-URL hook
combines that path with the current site's origin and ignores whole-cache
notifications.

```php
// Send a request for one of the site's own URLs to the nginx on this host.
// For PURGE, cache-turbo builds the key from that request, so nothing in the
// path or query has to be escaped into an argument.
function cache_turbo_request( $method, $url ) {
    $p = wp_parse_url( $url );
    if ( empty( $p['host'] ) ) {
        return;
    }
    // A browser also sends an apostrophe in the query as %27.
    $path = ( $p['path'] ?? '/' ) . ( isset( $p['query'] ) ? '?' . str_replace( "'", '%27', $p['query'] ) : '' );
    // Percent-encode spaces, " < > and non-ASCII bytes, as a browser sends them.
    $path = preg_replace_callback( '/[^\x21\x23-\x3b\x3d\x3f-\x7e]+/', function ( $m ) {
        return rawurlencode( $m[0] );
    }, $path );
    // Ask for the site by name, so TLS picks its server block, but connect to
    // this host. If a proxy in front of nginx ends TLS and nginx itself speaks
    // HTTP, set $scheme = 'http' and $port = 80 here.
    $scheme = $p['scheme'] ?? 'https';
    $port   = $p['port'] ?? ( 'http' === $scheme ? 80 : 443 );
    $ch     = curl_init( "$scheme://{$p['host']}:$port$path" );
    curl_setopt_array( $ch, array(
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_RESOLVE        => array( "{$p['host']}:$port:127.0.0.1" ),
        CURLOPT_SSL_VERIFYPEER => false, // loopback: an origin certificate
        CURLOPT_SSL_VERIFYHOST => 0,     // need not be publicly trusted
        CURLOPT_PROXY          => '',
        CURLOPT_PATH_AS_IS     => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 5,
    ) );
    $body   = curl_exec( $ch );
    $status = curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
    if ( false === $body || $status < 200 || $status > 299 ) {
        // Nothing was purged: the old page stays until it expires.
        error_log( "cache-turbo: $method {$p['host']} failed: " . ( curl_error( $ch ) ?: "HTTP $status" ) );
    }
}

function cache_turbo_site_origin() {
    $p = wp_parse_url( home_url() );
    return $p['scheme'] . '://' . $p['host']
        . ( isset( $p['port'] ) ? ':' . $p['port'] : '' );
}

function cache_turbo_purge_all() {
    cache_turbo_request( 'POST', cache_turbo_site_origin() . '/_cache?all=1' );
}

add_action( 'wphb_clear_page_cache', 'cache_turbo_purge_all', 10, 0 );

add_action( 'wphb_clear_cache_url', function ( $path = '' ) {
    if ( ! is_string( $path ) || 0 !== strpos( $path, '/' ) || 0 === strpos( $path, '//' ) ) {
        return;
    }
    cache_turbo_request( 'PURGE', cache_turbo_site_origin() . $path );
} );
```

`POST /_cache?all=1` clears the entire zone named by `cache_turbo_admin ct`.
If multiple sites share that zone, the full-zone hook purges all those sites'
cache-turbo entries. For per-URL invalidation, remove the
`wphb_clear_page_cache` hook above. Leaving it registered still calls
`cache_turbo_purge_all` whenever the API runs. Send `PURGE` for every affected
URL. For site-wide invalidation, assign each site a separate zone. Within the
same Redis database, those zones need non-overlapping `prefix=` values because
a full purge matches every key under `prefix*`. Separate Redis databases have
separate keyspaces.

The hook needs PHP's curl extension. It sends `PURGE` to the page's own URL, so the vhost above has to accept
it (`cache_turbo_purge on`, limited to `127.0.0.1`, and the `PURGE` rewrite).
`PURGE` removes the copy stored for that exact host, path and query as a visitor
without cookies gets it. Do not use `POST /_cache?key=` with an encoded key:
`key=` is not URL-decoded and ends at the first `&`.

To purge on publish independently of Hummingbird, hook the stock `save_post` /
`transition_post_status` events as shown in the WordPress guide. A new post
can also change the front page, category archive, and feed. Purge those URLs
too or let their TTLs expire. [WordPress publish hooks](wordpress.md#purging-on-publish)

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

- **Double-cache if Page Caching is left on.** This is the one that matters:
  with both caches live, a purge in one system doesn't touch the other. A
  post edit that clears Hummingbird's disk cache still leaves a stale
  cache-turbo entry (or vice versa) until its TTL expires — readers can see
  either the old or the new version depending on which layer answered.
  Disable Hummingbird's Page Caching module; don't run two full-page caches
  stacked on the same site.
- **Asset Optimization/minify is safe to keep on.** It rewrites the HTML PHP
  emits (combining/minifying `<script>`/`<link>` tags) *before* cache-turbo
  ever sees the response — so a cache-turbo HIT serves the already-optimized
  markup. No conflict, no double work on the hit path.
- **Gzip/Browser Caching headers are safe to keep on** for the same reason —
  they're response-shaping, not request-routing; cache-turbo's cached copy
  already carries whatever headers PHP set on the MISS that stored it.
- **CDN module is safe to keep on** — it rewrites asset URLs in the HTML
  before cache-turbo stores it, same as Asset Optimization.
- **`is_user_logged_in()` gating:** Hummingbird's page cache gates logged-in
  users through WP core's `is_user_logged_in()`
  (`core/modules/class-page-cache.php:877-878`). If that check were ever the
  *only* thing standing between an authenticated page and a shared cache, it
  would be Hummingbird's job to get right, not cache-turbo's — but it doesn't
  matter here, because the stock `wordpress` preset's `wordpress_logged_in_*`
  bypass is the actual safety floor at the nginx layer regardless of what
  Hummingbird's PHP-side check does or doesn't catch.

## PHP settings / gotchas

Hummingbird-specific PHP/host behaviour worth knowing when cache-turbo fronts
the site:

- **The `advanced-cache.php` drop-in stays even with Page Caching "off" in
  the UI.** Activating the Page Caching module writes
  `wp-content/advanced-cache.php` and sets `define( 'WP_CACHE', true );` in
  `wp-config.php`. Toggling the module off in the dashboard removes the config,
  but a leftover drop-in or a `WP_CACHE` line that another plugin also wants can
  linger. If you want cache-turbo to own the front outright, confirm
  `wp-content/advanced-cache.php` is gone (or is not Hummingbird's) and that no
  stale `WP_CACHE` constant is loading a dead drop-in on every request — the
  drop-in runs in PHP before WordPress proper, so a stale one is pure overhead
  on a cache-turbo MISS. Hummingbird itself warns when it detects a foreign
  `advanced-cache.php` (`class-page-cache.php` around line 255).
- **`.htaccess`-based Gzip/Browser Caching are inert on nginx.** The Gzip and
  Browser Caching (Caching) modules auto-write only Apache rules —
  `mod_deflate` / `mod_expires` blocks into `.htaccess`
  (`class-gzip.php::get_apache_code()`, `class-caching.php::get_apache_code()`).
  On Angie/nginx nothing reads `.htaccess`, so those toggles do nothing on their
  own. The plugin *does* expose an nginx snippet (`get_nginx_code()`) for you to
  paste into the vhost by hand, but until you do, gzip and long-lived asset
  expiry come from the nginx config, not Hummingbird. This is why the static-asset
  `location` block above sets its own `expires 30d;` rather than relying on the
  plugin.
- **Asset Optimization runs PHP-FPM only on a cache MISS.** Minify/combine
  work (scanning, concatenating, minifying JS/CSS) happens while PHP renders the
  page — i.e. on the MISS that populates cache-turbo, never on a HIT. Budget
  PHP-FPM workers and `max_execution_time` for that heavier miss-path render; a
  cold cache after a purge storm briefly concentrates that cost. The output is
  baked into the HTML cache-turbo stores, so HITs pay nothing.
- **opcache matters on the miss path.** Because every Hummingbird MISS (and
  every request while its own drop-in lookup runs, if Page Caching is left on)
  executes PHP, keep opcache warm and sized so the Asset Optimization and
  drop-in code paths stay compiled. With cache-turbo absorbing the HITs, the PHP
  that does run is exactly the expensive render work opcache most helps.

## See also

- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [README — The cache key](../README.md#the-cache-key)
- [`wordpress.md`](wordpress.md) — the WordPress preset baseline this page builds on
- [`woocommerce.md`](woocommerce.md) — the WooCommerce add-on preset
- [`docs/README.md`](README.md) — all presets
