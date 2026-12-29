# WP Fastest Cache + cache-turbo

_Last researched: 2026-07-18_

WP Fastest Cache (wordpress.org slug `wp-fastest-cache`, ~1M+ installs) is a
WordPress plugin that both writes its own static-HTML page cache **and** offers
minify/combine/CDN/browser-cache-header tooling. This doc is **not** a new
`cache_turbo_backend` preset — it's an interop guide for running cache-turbo
alongside it without the two page caches fighting.

- [The short version](#the-short-version)
- [Why not run both HTML caches](#why-not-run-both-html-caches)
- [Cookies: bypass vs key](#cookies-bypass-vs-key)
- [Vhost: page cache only](#vhost-page-cache-only)
- [Purging on publish](#purging-on-publish)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)
- [See also](#see-also)

## The short version

Run the stock `wordpress` preset (see [`wordpress.md`](wordpress.md)) and let
cache-turbo own the page cache. In WP Fastest Cache's settings:

- **Disable "Cache System"** (its HTML page-cache engine) — this is the one
  overlapping feature.
- **Keep** Minify HTML, Minify CSS, Combine CSS, Minify JS, Combine JS, CDN
  integration, and the browser-cache (`Cache-Control`/`expires`) header
  options if you find them useful — none of these duplicate what cache-turbo
  does, they change what the *origin* emits, which cache-turbo then caches
  once and serves many times.

```nginx
cache_turbo         ct;
cache_turbo_backend wordpress;
```

No WP-Fastest-Cache-specific bypass rules are needed — see cookies below.

## Why not run both HTML caches

WP Fastest Cache's page-cache mechanism writes static files to
`wp-content/cache/all/<uri>/index.html` (confirmed: plugin docs and its own
published nginx sample both reference this path). On Apache it serves them via
`.htaccess` `mod_rewrite`, checking the filesystem before PHP ever loads. On
**nginx there is no `.htaccess`/`mod_rewrite`**, so the plugin needs an
explicit nginx config to reproduce that filesystem short-circuit — its
published sample (see below) uses `try_files` against the same
`wp-content/cache/all/` paths, still bypassing PHP for a hit. If that nginx
snippet is **not** installed, there is **no PHP-level short-circuit at all**:
unlike some cache plugins, the free WP Fastest Cache ships **no**
`advanced-cache.php` drop-in (verified in the 1.4.9 source — it sets `WP_CACHE`
only as a narrow compatibility shim when the wp-postviews plugin is active, never
as a serving path). WordPress boots fully on every request, the plugin's
output-buffer hook re-renders the page and merely repopulates its own disk cache
— a full PHP render, far slower than either the plugin's own `try_files`
short-circuit or a pure cache-turbo nginx-layer HIT that never touches PHP-FPM at
all.

Either way — `try_files`-served or PHP-served — running WP Fastest Cache's page
cache **underneath** cache-turbo buys nothing: a cache-turbo HIT never reaches
nginx's `location ~ \.php$` block at all, so WP Fastest Cache's disk cache is
dead weight for every request that matters. It only fires on a cache-turbo
MISS/bypass, at which point you've paid for two page caches to store
functionally the same HTML. Turn its HTML caching off; let cache-turbo be the
only page cache in the stack.

## Cookies: bypass vs key

WP Fastest Cache does **not** define its own session/login cookie for cache
exclusion. Its "Exclude logged in users" setting checks WordPress core's
standard `wordpress_logged_in_*` auth cookie — the same cookie the
`wordpress` preset already bypasses on. No additional cookie name is needed.

| Cookie | Treatment | Why |
|---|---|---|
| `wordpress_logged_in_*` | **bypass** (preset default) | WP Fastest Cache's own "exclude logged-in users" relies on this same cookie — nothing extra to add |
| `wp-postpass_*` | **bypass** (preset default) | password-protected post reader |
| `comment_author_*` | **bypass** (preset default) | WP core personalizes the comment form for them |

Per-page/per-cookie exclusion (the plugin's own "Exclude" rules UI, e.g.
excluding `woocommerce_items_in_cart`) is a **WP-Fastest-Cache-internal**
setting that only matters if you leave its own HTML caching on. With its
HTML caching disabled per this doc, those rules are moot — cache-turbo's own
bypass/key rules (stock `wordpress` preset, plus `woocommerce` if relevant —
see [`woocommerce.md`](woocommerce.md)) are what actually govern the shared
edge cache.

*Unverified/community-reported:* some users report new cache files aren't
regenerated when "Cache logged-in Users"-style options are combined with
certain other settings — a plugin-internal quirk, irrelevant once its HTML
caching is turned off.

## Vhost: page cache only

Identical to the stock WordPress vhost in [`wordpress.md`](wordpress.md) — WP
Fastest Cache needs no special nginx handling once its own HTML cache is
disabled, because there's no `wp-content/cache/all/` `try_files` short-circuit
to wire in.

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
        }

        location = /_cache {
            cache_turbo_admin ct;
            allow 127.0.0.1;
            deny  all;
        }
    }
}
```

> **Official plugin nginx sample supersedes.** WP Fastest Cache publishes its
> own nginx snippet (`try_files` against `wp-content/cache/${host}/all${uri}`
> and `wp-content/cache/all${uri}`, with `error_page 418 = @cachemiss` /
> `419 = @mobileaccess` routing — the host-prefixed and `wpfc-mobile-cache`
> paths are confirmed in the 1.4.9 source; the exact `error_page` snippet is
> from the plugin's published nginx guide, unverified against the source tree)
> for sites running its HTML cache directly on nginx. **Do not use that snippet
> here** — it exists to serve *its own* disk cache, which this doc recommends
> disabling. The vhost above (cache-turbo only) replaces it.

## Purging on publish

Same shape as the stock WordPress flow in [`wordpress.md`](wordpress.md) — wire
cache-turbo's admin/purge endpoint from WordPress's publish hook. WP Fastest
Cache's own `WpFastestCache::deleteCache()` runs on its `on_all_status_transitions`
hook (confirmed in the plugin source: publish-status transitions trigger its
internal cache clear) — that call is harmless to leave in place even with its
HTML caching disabled, but it purges *its own* (now-empty) disk cache, not
cache-turbo's. Add cache-turbo's own purge alongside it in a mu-plugin:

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

add_action( 'transition_post_status', function ( $new_status, $old_status, $post ) {
    if ( $new_status !== 'publish' && $old_status !== 'publish' ) {
        return;
    }
    // The URL of the page while published: WordPress gives a draft another
    // one and adds "__trashed" to the name of a trashed post. After a change
    // of the slug, the copy under the old URL stays until it expires.
    $shown              = clone $post;
    $shown->post_status = 'publish';
    if ( 'trash' === $post->post_status ) {
        // A long slug is cut before the suffix; WordPress keeps the old one here.
        $shown->post_name = get_post_meta( $post->ID, '_wp_desired_post_slug', true )
            ?: preg_replace( '/__trashed(-\d+)?$/', '', $shown->post_name );
    }
    cache_turbo_request( 'PURGE', get_permalink( $shown ) );
}, 10, 3 );
```

The hook needs PHP's curl extension. It sends `PURGE` to the page's own URL, so the vhost above has to accept
it (`cache_turbo_purge on`, limited to `127.0.0.1`, and the `PURGE` rewrite).
`PURGE` removes the copy stored for that exact host, path and query as a visitor
without cookies gets it. Do not use `POST /_cache?key=` with an encoded key:
`key=` is not URL-decoded and ends at the first `&`.

```bash
curl -k --noproxy '*' --resolve example.com:443:127.0.0.1 -X PURGE 'https://example.com/blog/my-post/'
curl -k --noproxy '*' --resolve example.com:443:127.0.0.1 -X POST 'https://example.com/_cache?all=1'   # after a theme/minify-settings change
```

As with stock WordPress, also purge the front page, relevant category
archives, and the feed — or accept the TTL on them. A change to WP Fastest
Cache's own minify/combine settings changes the HTML/CSS/JS every cached page
serves, so treat a settings save there the same as a theme change: `?all=1`.

## Checking it works

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

```bash
curl -s -o /dev/null -D- https://example.com/blog/hello/ \
    | grep -i x-cache-turbo   # MISS
curl -s -o /dev/null -D- https://example.com/blog/hello/ \
    | grep -i x-cache-turbo   # HIT

curl -s -o /dev/null -D- -H 'Cookie: wordpress_logged_in_abc=user|123|hash' \
     https://example.com/blog/hello/ | grep -i x-cache-turbo       # BYPASS
```

Also confirm WP Fastest Cache's own cache is actually off:
`wp-content/cache/all/` should not be growing new `index.html` files after a
purge-and-revisit cycle. If it is, its "Cache System" toggle is still on.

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

- **Leaving "Cache System" on stacks both caches for no benefit.** WP Fastest
  Cache's output-buffer cache hook runs *inside* the PHP request path (there is
  no `advanced-cache.php` drop-in in the free plugin) — a cache-turbo HIT never
  reaches PHP at all, so the plugin's cache is never consulted on a hit. A
  cache-turbo MISS or bypass, though, hits
  **both**: PHP renders, WP Fastest Cache writes its own disk-cache copy of
  the exact same response cache-turbo is about to store at the edge anyway.
  Pure wasted disk I/O with zero improvement to what the visitor experiences —
  turn "Cache System" off.
- **The plugin's minify/combine output still needs a cache-turbo purge.**
  Changing minify/combine/CDN settings regenerates the CSS/JS the *next*
  origin render will emit, but any already-cached HTML in cache-turbo still
  points at the old asset URLs/hashes until you purge (`?all=1`).
- **Don't install the plugin's own nginx `try_files` snippet.** It exists to
  serve `wp-content/cache/all/` directly — with HTML caching disabled that
  directory stays empty and the snippet is dead weight (and if it somehow
  DOES ever find files there, it's serving stale content cache-turbo doesn't
  know about).
- **Premium version.** WP Fastest Cache Premium adds features (image
  optimization, additional CDN options) that don't change any of the above —
  the free version's "Cache System" toggle is the one that matters here, and
  it's present in both tiers.

## PHP settings / gotchas

WP-Fastest-Cache-specific PHP-side behaviour worth knowing when it runs behind
cache-turbo on nginx/Angie. None of this changes the cache-turbo config above —
it's about what the plugin does inside PHP-FPM.

- **`.htaccess`/`mod_rewrite` delivery is inert on nginx.** WP Fastest Cache's
  page cache *and* its WebP delivery are driven by rules it writes into
  `.htaccess` (`# BEGIN WpFastestCache … RewriteRule` for the HTML cache,
  `# BEGIN WEBPWpFastestCache …` for WebP). Angie/nginx never reads `.htaccess`,
  so every one of those rules is dead — the plugin's admin panel can still report
  the cache as "active" while, on the wire, delivery falls through to a full
  PHP-FPM render (WordPress boots, the plugin's output-buffer hook re-renders and
  repopulates its disk cache). This is the mechanism behind disabling its page
  cache entirely: on nginx it was never short-circuiting anything cache-turbo
  doesn't already do at the edge.
- **Preload hammers PHP-FPM.** The preload feature (and its sitemap-preload
  variant) walks your URL list and fetches each one with `wp_remote_get()`
  (verified in the 1.4.9 source) — a real HTTP request back into the site,
  `wpFastestCachePreload_number` at a time (default 4). Every fetch is a full
  origin render through PHP-FPM. With cache-turbo owning the front, warming the
  plugin's now-disabled disk cache buys nothing but load — leave preload **off**
  and let cache-turbo warm naturally (or via its own admin/purge tooling). If you
  do run it for some other reason, keep `wpFastestCachePreload_number` low so it
  doesn't saturate the FPM pool.
- **Image optimization / WebP is a premium, origin-side concern.** Image
  optimization lives in WP Fastest Cache **Premium**
  (`WpFastestCacheImageOptimisation`), and its WebP *delivery* is the `.htaccess`
  rule block above — inert on nginx. If you want WebP served, do it at the origin
  (the premium optimizer rewrites `<img>`/`<picture>` markup in the buffered HTML,
  which cache-turbo then caches as-is) or at the nginx layer; don't rely on the
  plugin's `mod_rewrite` WebP switch. Either way it only changes what the origin
  emits on a MISS — treat a WebP/optimization settings change like a minify change
  and purge cache-turbo (`?all=1`).
- **opcache.** The plugin is ordinary PHP; keep PHP-FPM opcache on as usual. Its
  minify/combine writes new asset files under `wp-content/cache/wpfc-minified/`,
  but those are static `.css`/`.js` served straight off disk — not PHP — so
  opcache never touches them, and no opcache reload is needed after a
  minify-settings change (a cache-turbo `?all=1` purge is — see above). Only a
  plugin *update* changes the `.php` files opcache holds.
- **`wpfc-*` cache directories.** With its page cache off you'll still see the
  plugin create sibling dirs under `wp-content/cache/`: `wpfc-minified/`
  (minified CSS/JS — keep it, that's the origin-speedup half) and, if mobile or
  widget caching ever ran, `wpfc-mobile-cache/` and `wpfc-widget-cache/`. Only
  `all/` is the HTML page cache this doc tells you to disable; the `wpfc-*`
  siblings are asset/fragment caches and are safe (and useful) to leave. Don't
  point any nginx `try_files` at `all/` — see the vhost note above.

## See also

- [`wordpress.md`](wordpress.md) — the baseline WordPress preset this doc
  builds on (cookie table, vhost, purge-on-publish pattern)
- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [README — The cache key](../README.md#the-cache-key)
- [`woocommerce.md`](woocommerce.md) — the WooCommerce add-on preset
- [`docs/README.md`](README.md) — all presets
