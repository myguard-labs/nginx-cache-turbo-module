# W3 Total Cache + cache-turbo

_Last researched: 2026-07-18_

W3 Total Cache (`w3-total-cache`, 900k+ installs) is the most feature-heavy WP
caching plugin — page cache, minify, object cache, database cache, browser
cache, CDN, all in one settings screen. This is **not a new backend preset**:
it's an interop doc, because W3TC is the plugin most likely to already own
every cache layer on the box, including Redis. Use the `wordpress` preset
([wordpress.md](wordpress.md)) unchanged; this page is about turning off the
one W3TC module that fights it.

- [The short version](#the-short-version)
- [Cookies: bypass vs key](#cookies-bypass-vs-key)
- [Redis: keep them on separate DBs](#redis-keep-them-on-separate-dbs)
- [Vhost: page cache + Redis L2](#vhost-page-cache--redis-l2)
- [Purging on publish](#purging-on-publish)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

**Disable W3TC's Page Cache module. Keep everything else.**

Performance → General Settings → uncheck **Page Cache**. Leave Object Cache,
Database Cache, Minify, Browser Cache, and CDN enabled if you were already
using them.

Why the split: cache-turbo and W3TC's page cache both do the same job (serve
whole rendered HTML for anonymous visitors without hitting PHP), so running
both is pure redundancy at best and a correctness trap at worst — two full-page
caches independently deciding what's safe to store means two independently
wrong answers are possible. Object Cache and Database Cache are a different
layer entirely: they speed up **PHP itself** (the origin cache-turbo falls
through to on a MISS), exactly like WordPress's own object-cache drop-in
described in [wordpress.md](wordpress.md#wordpresss-own-object-cache--a-different-thing).
Nothing about that layer conflicts with a page cache in front of it — keep it.

On nginx, W3TC does something the Apache-only caching plugins can't: when it
detects nginx (`Util_Environment::is_nginx()`), its Page Cache module **writes a
real nginx config fragment** — by default `<site-root>/nginx.conf`, or a path you
set under Performance → General Settings (e.g. `/etc/nginx/conf.d/w3tc.conf`) —
that you then `include` in your `server` block. What that fragment does depends on
the page-cache engine (verified against W3TC 2.10.2, `PgCache_Environment.php`):

| Page cache method (engine) | On nginx |
|---|---|
| Disk: Basic (`file`) | Functions — PHP still runs on every request (via the `advanced-cache.php` drop-in) to check for a cached file and serve it, then exits early. Not free (PHP bootstraps every hit), just cheaper than a full render. No nginx fragment involved. |
| Disk: Enhanced (`file_generic`) | **A genuine zero-PHP front cache — this is the double-cache.** The generated fragment ends in `rewrite .* "<cache-file>" last;`, serving the pre-rendered `.html` / `.html_gzip` / `.html_br` straight from disk with no PHP at all — the nginx equivalent of the Apache `mod_rewrite` path. It works only if you `include` W3TC's `nginx.conf`; W3TC's own `verify_file_generic_rewrite_working()` nags when you haven't. Once included, it front-caches exactly like cache-turbo. |
| Memcached (`nginx_memcached`) | **Also a zero-PHP front cache.** The fragment emits a `location` block with `set $memcached_key …; memcached_pass …;`, serving the page from nginx's own `memcached` module — no PHP. Same double-cache hazard as Disk: Enhanced. |
| Redis / Memcached (PHP engine) | PHP runs (via `advanced-cache.php`) and looks the page up in Redis/Memcached instead of on disk. Cheaper than a full render, but still a per-request PHP bootstrap — not a front cache, no nginx fragment. |
| Opcache | Stores compiled PHP opcode, not page HTML — unrelated to page caching regardless of web server. |

So on nginx W3TC has **two** engines (Disk: Enhanced and nginx+Memcached) that
genuinely serve whole pages before PHP — precisely cache-turbo's job. Running
either in the same `server` block as cache-turbo is a true double front-cache: two
independent layers deciding what's safe to store, two ways to be wrong. The
remaining engines still cost a PHP bootstrap per request. Either way the
recommendation is the same — turn the module off and let cache-turbo own the nginx
front.

## Cookies: bypass vs key

W3TC's own page-cache "don't cache for logged-in users" logic rides WordPress
core's `wordpress_logged_in_*` cookie — same signal the `wordpress` preset
already bypasses on. **Nothing new to add for identity.**

| Cookie | Treatment | Why |
|---|---|---|
| `wordpress_logged_in_*` | **bypass** (preset, auto) | same as stock WP — see [wordpress.md](wordpress.md#cookies-bypass-vs-key) |
| `wp-postpass_*` | **bypass** (preset, auto) | password-protected post reader |
| `comment_author_*` | **bypass** (preset, auto) | commenter personalization |
| `w3tc_referrer` | **key (variant) — only if you use Referrer / User-Agent Groups** | Confirmed in source (W3TC 2.10.2, `Mobile_Referrer.php`, `W3TC_REFERRER_COOKIE_NAME`). Not an identity or session cookie: W3TC sets it only when a Referrer Group or User-Agent Group is enabled, to store the visitor's referrer so the cached *variant* stays consistent across page views. It carries no login signal. If you run those groups it's the cookie W3TC varies caching on — mirror it into `cache_turbo_key_cookie` so cache-turbo varies the same way; if you don't use the groups it is never set. |
| `w3tc_logged_out` | **bypass — optional, transient** | Confirmed in source (`PgCache_Plugin.php` sets it in `on_logout()`, clears it in `on_login()`; `PgCache_Environment.php` adds it to `$reject_cookies` unconditionally in the **Apache** generator, `rules_core_generate_apache()`; the **nginx** generator, `rules_core_generate_nginx()`, adds it only when the page-cache engine is `file_generic` (Disk: Enhanced) — so on an nginx box running any other engine W3TC never emits a `w3tc_logged_out` rule at all). It is a deliberate, short-lived signal set for the one request right after logout, so W3TC's own page cache is bypassed during the transition (`wordpress_logged_in_*` is already gone by then). Not "safe to ignore" — it's a real bypass cookie in W3TC's logic. Low-stakes for cache-turbo (transient, and an anonymous cache hit is usually fine), but adding it to `cache_turbo_bypass` is correct belt-and-braces if you want the just-logged-out request to always render fresh. |

No new *key* cookies either — W3TC doesn't add a presentation/variant cookie
of its own the way a multilingual plugin would. If you also run a W3TC Cookie
Groups configuration to vary caching by some custom cookie, mirror that
choice into `cache_turbo_key_cookie` yourself; it's a site-specific rule the
plugin can't tell us in general.

## Redis: keep them on separate DBs

**This is the one that bites.** W3TC users are, more than any other WP
caching plugin's users, already running Redis for Object Cache and/or
Database Cache before cache-turbo ever enters the picture. Same rule as
[xenforo.md's Redis section](xenforo.md#xenforos-own-object-cache-redis--a-different-thing):
**cache-turbo's L2 and W3TC's Redis config must use different DB numbers
and/or prefixes on the same Redis instance.**

W3TC's Object/DB Cache Redis settings live in Performance → General
Settings → Object Cache / Database Cache (or `wp-config.php` for some
setups), independent of nginx:

```text
Object Cache Method:   Redis
Redis hostname:port:   10.0.0.5:6379
Redis database:        1        <-- NOT the DB cache-turbo's L2 uses
```

cache-turbo's L2 gets its own DB:

```nginx
cache_turbo_redis redis://10.0.0.5:6379/0 prefix=w3tc-ct: timeout=250ms
                  keepalive=32 keepalive_timeout=60s;
```

If both point at the same DB, `curl -X POST '.../_cache?all=1'` (cache-turbo's
own purge) risks colliding key namespaces with W3TC's object-cache keys —
worst case, a `FLUSHDB`-style operation on either side takes out both layers.
Distinct DB numbers make that structurally impossible; a distinct `prefix=`
on top is cheap insurance if you're ever unsure which DB W3TC actually landed
on (its settings UI has moved around across versions).

## Vhost: page cache + Redis L2

Standard `wordpress` preset, with the L2 wired up — reuse this as-is if
you're migrating a W3TC-with-Redis install to cache-turbo.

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

    # Shared L2 — DB 0, distinct from W3TC's Object/DB Cache (DB 1 above).
    cache_turbo_redis redis://10.0.0.5:6379/0 prefix=w3tc-ct: timeout=250ms
                      keepalive=32 keepalive_timeout=60s;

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
            cache_turbo_valid         404 410 1m;
            cache_turbo_preset        balanced;   # SWR: serve stale while one refresh runs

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

## Purging on publish

W3TC hooks WordPress's `save_post` / `transition_post_status` internally and
calls its own `w3tc_flush_post()` (single post) or `w3tc_flush_all()` (full
flush) to purge **its own** page cache. Turning off W3TC's Page Cache module
does not disable those hooks firing for its *other* modules (minify, object
cache still purge appropriately) — it just means there's no page cache left
for them to act on.

Wire cache-turbo's own purge from the same `save_post` event, independently —
the two plugins' flush hooks don't talk to each other:

```php
// mu-plugin, alongside any existing W3TC purge hooks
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
    // A draft that was never public has no cached page.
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
    $url = get_permalink( $shown );
    if ( $url ) {
        cache_turbo_request( 'PURGE', $url );
    }
}, 20, 3 );
```

The hook needs PHP's curl extension. It sends `PURGE` to the page's own URL, so the vhost above has to accept
it (`cache_turbo_purge on`, limited to `127.0.0.1`, and the `PURGE` rewrite).
`PURGE` removes the copy stored for that exact host, path and query as a visitor
without cookies gets it. Do not use `POST /_cache?key=` with an encoded key:
`key=` is not URL-decoded and ends at the first `&`.
If you added `w3tc_referrer` to `cache_turbo_key_cookie`, `PURGE` leaves the
copies stored for that cookie's values until they expire.

Same caveat as [wordpress.md](wordpress.md#purging-on-publish): a new post
also changes the front page, category archives, and feeds — purge those too,
or accept the TTL on them.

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

- **Turn off Page Cache, not the whole plugin.** Deactivating W3TC entirely
  also kills Minify, Object Cache, Database Cache, Browser Cache and CDN
  rewriting — all genuinely useful and orthogonal to page caching. Disable
  only the Page Cache module in Performance → General Settings.
- **Leaving W3TC's Page Cache ON wastes work for nothing.** Even in
  Memcached/Redis mode, every cache-turbo MISS that falls through to PHP
  still pays W3TC's own page-cache lookup/miss overhead on the way in — a
  second cache check that can never win a race it's disabled from winning
  (cache-turbo already decided this wasn't a hit). Pure tax, zero benefit.
- **Disk: Enhanced writes an nginx fragment + `WP_CACHE` — clean both up when
  you disable it.** On an nginx-detected install W3TC does *not* touch
  `.htaccess`; it writes its page-cache rules to `<site-root>/nginx.conf` (or the
  path you set) and toggles `define('WP_CACHE', true)` plus the
  `advanced-cache.php` drop-in. If you `include` that fragment it front-caches
  (the double-cache above); if you don't, it silently serves nothing and W3TC
  nags. Turning Page Cache off from the W3TC UI removes the `advanced-cache.php`
  drop-in and the `WP_CACHE` define — but the `include` line you added by hand to
  your `server` block is yours to delete, so the next person auditing the vhost
  doesn't find dead W3TC rewrite rules next to cache-turbo's.
- **Minify and Fragment Cache are unaffected — keep them enabled.** Both
  operate on PHP-rendered output before/independent of whether a page cache
  stores the result; orthogonal to cache-turbo either way.
- **Object Cache / DB Cache Redis and cache-turbo's L2 Redis must not share a
  DB number.** See the [Redis section](#redis-keep-them-on-separate-dbs)
  above — this is the mistake most likely to actually happen on a W3TC box,
  because the Redis instance is usually already there.
- **`Set-Cookie` responses are never stored** by cache-turbo regardless of
  what W3TC does — that floor is unconditional, same as every other preset.

## PHP settings / gotchas

W3TC-specific notes for the PHP origin cache-turbo falls through to on a MISS.
All plugin-specific; generic PHP-FPM / opcache tuning lives in
[wordpress.md](wordpress.md).

- **The nginx page-cache fragment double-caches — the one that matters.** W3TC's
  Disk: Enhanced (`file_generic`) and nginx+Memcached (`nginx_memcached`) engines
  write a real nginx fragment that serves whole pages before PHP (see the table
  above). If it's `include`d in the same `server` block as cache-turbo you have
  two front caches stacked. Disable Page Cache; keep the fragment out of the
  vhost.
- **Object Cache / DB Cache drop-ins are the good half — keep them.** W3TC
  installs `wp-content/object-cache.php` (object cache) and `wp-content/db.php`
  (database cache) drop-ins that back onto Redis or Memcached. They cache *inside*
  PHP, so they only pay off on a cache-turbo MISS — exactly where you want the
  origin faster. They never front-cache and never conflict with cache-turbo. Just
  keep their Redis on a different DB/prefix than cache-turbo's L2 (see the
  [Redis section](#redis-keep-them-on-separate-dbs)).
- **`advanced-cache.php` is the page-cache drop-in — it goes away with Page
  Cache.** W3TC's `advanced-cache.php` (loaded by `wp-settings.php` before the
  plugin, gated on `define('WP_CACHE', true)`) is what makes the Disk: Basic and
  PHP-Redis/Memcached engines run their lookup on every request. Turning Page
  Cache off from the UI removes the drop-in and the `WP_CACHE` define; don't leave
  a stale `advanced-cache.php` behind — W3TC warns if a foreign one is present.
- **Minify runs in PHP on a MISS — orthogonal, keep it.** W3TC Minify
  rewrites/combines CSS/JS in the rendered output before it leaves PHP. It costs a
  little origin CPU per full render but nothing at the nginx layer, and cache-turbo
  simply caches the already-minified HTML. No conflict.
- **Opcache is opcode, not pages.** W3TC's "Opcache" option manages PHP's opcode
  cache (compiled bytecode). It speeds every PHP bootstrap and is unrelated to page
  caching — keep it on; it helps the origin cache-turbo falls through to.

## See also

- [wordpress.md](wordpress.md) — the baseline preset this doc builds on;
  cookie table, vhost syntax, and purge pattern are unchanged here.
- [woocommerce.md](woocommerce.md) — if the site also runs WooCommerce,
  stack `cache_turbo_backend wordpress woocommerce;`.
- [xenforo.md — XenForo's own object cache](xenforo.md#xenforos-own-object-cache-redis--a-different-thing) —
  the same Redis-DB-separation pattern documented for a different CMS.
- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend) —
  the preset table and how `cache_turbo_backend` composes.
- [README — Redis L2](../README.md#redis-l2-shared-cache) — full L2 DSN
  syntax, TLS, keepalive.
