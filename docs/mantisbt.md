# MantisBT + cache-turbo

_Last researched: 2026-11-07 (MantisBT 2.28.4)._

MantisBT (`cache_turbo_backend mantisbt;`, with `mantis` as an alias) has
cacheable public issues and changelogs, but several kinds of visitor state. The
preset errs toward bypass for project/filter preferences.

## Preset rules

<!-- markdownlint-disable MD013 -->

| Check | Values |
| --- | --- |
| Cookie-name suffix, non-empty | `_STRING_COOKIE`, `_PROJECT_COOKIE`, `_VIEW_ALL_COOKIE`, `_BUG_LIST_COOKIE`, `_collapse_settings` |
| Cookie substring | `PHPSESSID=` |
| URI prefixes | login/signup/account/form entry points, `/admin/`, `/api/` |
| Query args | `key` |

<!-- markdownlint-enable MD013 -->

`key` is the RSS feed login: `issues_rss.php` and `news_rss.php` authenticate
from `?username=&key=` with no cookie, so a member's private feed would
otherwise be cached under the public key.

Mantis prepends `$g_cookie_prefix` (default `MANTIS`) to the symbolic names in
[`config_defaults_inc.php`](https://github.com/mantisbt/mantisbt/blob/master/config_defaults_inc.php),
so exact defaults are unsafe. Suffix matching survives a renamed install.
`_STRING_COOKIE` is issued only by the successful auth path in
[`authentication_api.php`](https://github.com/mantisbt/mantisbt/blob/master/core/authentication_api.php).

Form-security tokens are stored in a lazily created native PHP session by
[`form_api.php`](https://github.com/mantisbt/mantisbt/blob/master/core/form_api.php).
That session uses PHP's default `PHPSESSID`, and Mantis sets
`session_cache_limiter('private_no_expire')` in
[`session_api.php`](https://github.com/mantisbt/mantisbt/blob/master/core/session_api.php).
The cookie rule plus implied `Cache-Control` honor provide both request- and
response-side protection.

## Vhost core

Place this map in `http` and include the deployed admin and API paths, with
any mount prefix. The preset's script rules still apply to direct PHP entry
points. See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
map $request_uri $mantisbt_private_route {
    # Keep encoded or non-canonical paths outside this cache.
    ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
    default 0;
    ~^/(?:admin|api)(?:[/?]|$) 1;
}
```

```nginx
location / {
    try_files $uri $uri/ /index.php$is_args$args;
}

location ~ \.php$ {
    cache_turbo         ct;
    cache_turbo_backend mantisbt;
    # These lists replace inherited predicates; repeat any custom
    # parent cookie or access guards here as well.
    cache_turbo_bypass  $mantisbt_private_route;
    cache_turbo_no_store $mantisbt_private_route;
    cache_turbo_key     $host$request_uri;
    cache_turbo_valid   30s;
    cache_turbo_preset  conservative;

    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass unix:/run/php/php-fpm.sock;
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
cache_turbo_valid   30s;
```

This example configures a fresh TTL of `30s`. A location that honors origin
freshness can use a lifetime from the response. For a qualifying origin
failure, the ordinary `cache_turbo_keep_stale` fallback lasts up to `2h`
when the response policy allows it.
See [qualifying failures](../README.md#which-failures-count-as-the-origin-is-down)
and [outage handling](../README.md#what-outage-handling-cannot-do).

## Verify and caveats

```bash
# Public issue: MISS then HIT.
curl -s -o /dev/null -D- 'https://bugs.example.com/view.php?id=1' | grep -i x-cache
curl -s -o /dev/null -D- 'https://bugs.example.com/view.php?id=1' | grep -i x-cache

# Custom cookie prefix and anonymous form session: BYPASS.
curl -s -o /dev/null -D- -H 'Cookie: ACME_STRING_COOKIE=token' \
  'https://bugs.example.com/view.php?id=1' | grep -i x-cache
curl -s -o /dev/null -D- -H 'Cookie: PHPSESSID=token' \
  'https://bugs.example.com/view.php?id=1' | grep -i x-cache
```

- If PHP's `session.name` is not `PHPSESSID`, add the configured name with both
  `cache_turbo_bypass` and `cache_turbo_no_store`. The origin's `private`
  limiter is a safety net, but do not deliberately leave the request invisible.
- The suffix rules survive a changed `$g_cookie_prefix`; they cannot discover a
  completely custom `$g_string_cookie`, `$g_project_cookie`, or other individual
  cookie-name setting. Add both directives for every such renamed cookie.
- Custom plugins and SOAP/REST mounts need their own URI review.
- Keep `cache_turbo_cache_control honor`; changing it to `ignore` discards
  Mantis's own private-session protection.
