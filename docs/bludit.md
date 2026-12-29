# Bludit + cache-turbo

_Last researched: 2026-07-26 (Bludit `master`)._

Bludit is another clean fit. Its public bootstrap does not start a PHP session;
the admin bootstrap does.

## Preset

```nginx
cache_turbo         ct;
cache_turbo_backend bludit;
```

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| Cookie substrings | `BLUDIT-KEY` (also catches `__Secure-BLUDIT-KEY`), `BLUDITREMEMBERUSERNAME=`, `BLUDITREMEMBERTOKEN=` |
| URI prefixes | `/admin`, `/install.php` |
| Query args | `authentication` |

<!-- markdownlint-enable MD013 -->

The fixed session name is defined in Bludit's
[`session.class.php`](https://github.com/bludit/bludit/blob/master/bl-kernel/helpers/session.class.php).
Only [`boot/admin.php`](https://github.com/bludit/bludit/blob/master/bl-kernel/boot/admin.php)
starts it. The remember-cookie literals and stock admin slug are defined in
[`boot/variables.php`](https://github.com/bludit/bludit/blob/master/bl-kernel/boot/variables.php).
That source split is why a public page remains cacheable instead of every guest
being bypassed.

## Vhost core

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 128m;

    # /admin is a clean route rewritten to /index.php. Preserve the original
    # request classification across that internal redirect.
    map $request_uri $bludit_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default                     0;
        ~^/admin(?:/|\?|$)          1;
    }

    server {
        server_name example.com;
        root /var/www/bludit;

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo         ct;
            cache_turbo_backend bludit;
            cache_turbo_key     $host$request_uri;
            cache_turbo_valid   300s;
            cache_turbo_preset  balanced;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass  $bludit_private_route;
            cache_turbo_no_store $bludit_private_route;

            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass unix:/run/php/php-fpm.sock;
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
cache_turbo_valid   300s;
```

This example configures a fresh TTL of `300s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Verify and gotchas

```bash
# Public post: MISS then HIT.
curl -s -o /dev/null -D- https://example.com/post | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/post | grep -i x-cache

# Both secure session spelling and admin path: BYPASS.
curl -s -o /dev/null -D- -H 'Cookie: __Secure-BLUDIT-KEY=token' \
  https://example.com/post | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/admin/ | grep -i x-cache
```

- If a fork changes `ADMIN_URI_FILTER`, add that path to the
  `$bludit_private_route` map; current upstream fixes it to `admin`.
- Plugins can start a session or add private public routes. A response that sets
  a cookie is never stored, but subsequent requests need the plugin's stable
  state cookie in a local bypass/no-store rule if it is not one of the names
  above.
- A subdirectory install needs `cache_turbo_backend_prefix /blog/;`.
