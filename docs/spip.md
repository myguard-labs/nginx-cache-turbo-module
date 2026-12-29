# SPIP + cache-turbo

_Last researched: 2026-07-26 (SPIP `spip/ecrire` 5.x)._

SPIP already has an internal template cache, but an nginx page cache still
removes PHP/bootstrap work on anonymous reads. The preset is deliberately
conservative about presentation cookies.

## Preset rules

```nginx
cache_turbo         ct;
cache_turbo_backend spip;
```

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| Cookie-name suffix, non-empty | `_session`, `_admin`, `_lang`, `_lang_ecrire`, `_accepte_ajax` |
| URI prefixes | `/ecrire` |
| Query args, any value | `action`, `var_mode` |

<!-- markdownlint-enable MD013 -->

SPIP's default `$cookie_prefix` is `spip` in
[`bootstrap/config/globals.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/bootstrap/config/globals.php),
while [`inc/cookie.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/inc/cookie.php)
rewrites every `spip_*` wire name when an operator changes it. Matching the
invariant suffix keeps a renamed install protected. The session, admin and
language writers are visible in
[`bootstrap/inc/auth.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/bootstrap/inc/auth.php),
[`action/cookie.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/action/cookie.php)
and [`action/converser.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/action/converser.php).

Language and Ajax-capability cookies are not authentication, but they can change
the rendered response. They bypass rather than enter the key: that costs a miss
for those visitors and cannot let a client steer a shared cache bucket.
`var_mode` selects recalculate, preview and debug modes in
[`bootstrap/inc/initialization.php`](https://git.spip.net/spip/ecrire/-/blob/5.x/bootstrap/inc/initialization.php);
`action` dispatches action handlers. Both bypass even without a cookie.

## Vhost core

The PHP handler uses the original request to keep these routes outside the
cache after `try_files`. Use the deployed private-area path, including any
mount prefix.
See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $spip_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:ecrire)(?:[/?]|$) 1;
    }

    server {
        server_name example.com;
        root /var/www/spip;

        location / {
            try_files $uri $uri/ /spip.php?$args;
        }

        location ~ \.php$ {
            cache_turbo         ct;
            cache_turbo_backend spip;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $spip_private_route;
            cache_turbo_no_store      $spip_private_route;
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

If `_DIR_RESTREINT_ABS` moves the private area away from `/ecrire`, add the
actual URI. If the whole site is mounted below `/site/`, use
`cache_turbo_backend_prefix /site/;`.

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
# Shared page: MISS then HIT.
curl -s -o /dev/null -D- https://example.com/spip.php?page=sommaire | grep -i x-cache
curl -s -o /dev/null -D- https://example.com/spip.php?page=sommaire | grep -i x-cache

# Custom prefix proves suffix matching; preview proves query classification.
curl -s -o /dev/null -D- -H 'Cookie: ACME_session=token' \
  https://example.com/spip.php?page=sommaire | grep -i x-cache
curl -s -o /dev/null -D- \
  'https://example.com/spip.php?page=sommaire&var_mode=preview' | grep -i x-cache
```

Use a short TTL or purge when publishing. SPIP's internal invalidation cannot
directly invalidate an independent nginx entry.
