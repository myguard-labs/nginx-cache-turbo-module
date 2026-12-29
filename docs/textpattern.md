# Textpattern + cache-turbo

_Last researched: 2026-07-26 (Textpattern `dev` branch)._

Textpattern is a strong page-cache fit: public articles are shared HTML, while
every successful login produces fixed-name cookies that the proxy can see.

## Preset

```nginx
cache_turbo         ct;
cache_turbo_backend textpattern;   # implies cache_turbo_cache_control honor
```

| Check | Values |
| --- | --- |
| Cookie substrings | `txp_login_public=`, `txp_login=` |
| URI prefixes | `/textpattern` |
| Query args | — |

The cookie choices come from Textpattern's current
[`txp_auth.php`](https://github.com/textpattern/textpattern/blob/dev/textpattern/include/txp_auth.php):
the admin cookie and public-path cookie are both written on successful login and
cleared on logout. Public rendering checks `txp_login_public` in
[`txplib_misc.php`](https://github.com/textpattern/textpattern/blob/dev/textpattern/lib/txplib_misc.php),
so it is the load-bearing frontend rule. Anonymous article reads do not receive
either cookie.

`/textpattern` is the stock admin directory. If you rename it, put the actual
path in the vhost map. The route guard also applies before a login cookie is
present.

## Vhost core

The PHP handler uses the original request to keep these routes outside the
cache after `try_files`. Use the deployed admin path, including any mount
prefix.
See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $textpattern_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:textpattern)(?:[/?]|$) 1;
    }

    server {
        server_name example.com;
        root /var/www/textpattern;

        location / {
            try_files $uri $uri/ /index.php$is_args$args;
        }

        location ~ \.php$ {
            cache_turbo         ct;
            cache_turbo_backend textpattern;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $textpattern_private_route;
            cache_turbo_no_store      $textpattern_private_route;
            cache_turbo_key     $host$request_uri;
            cache_turbo_valid   120s;
            cache_turbo_preset  balanced;

            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass unix:/run/php/php-fpm.sock;
        }
    }
}
```

For a subdirectory install, declare it: `cache_turbo_backend_prefix /blog/;`.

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
cache_turbo_valid   120s;
```

This example configures a fresh TTL of `120s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Verify

```bash
# Public article: MISS then HIT.
curl -s -o /dev/null -D- https://example.com/article | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/article | grep -i x-cache

# Editor and admin: never HIT.
curl -s -o /dev/null -D- -H 'Cookie: txp_login_public=token' \
  https://example.com/article | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/textpattern/ | grep -i x-cache
```

Keep TTLs short or purge on publish: the preset separates shared from private
traffic; it does not know when an article changed.
