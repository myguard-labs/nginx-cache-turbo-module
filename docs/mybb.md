# MyBB + cache-turbo

_Last researched: 2026-11-07 (MyBB 1.8.41)_

Caching a MyBB board (verified against MyBB 1.8.40). Clean case: the login
cookie is only ever written on login success, no value predicate needed.

- [The short version](#the-short-version)
- [Why presence alone is safe here](#why-presence-alone-is-safe-here)
- [Vhost](#vhost)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend mybb;
```

## Why presence alone is safe here

MyBB's login cookie is named literally **`mybbuser`** — there is no `mybb_`
prefix baked into the base name. MyBB's optional **`cookieprefix`** board
setting (Admin CP → Configuration → Cookies and HTTP) is prepended to *every*
cookie MyBB sets and **defaults to empty** (`inc/functions.php` `my_setcookie()`
does `"{$settings['cookieprefix']}{$name}"`; install default is blank), so on a
stock board the wire name is exactly `mybbuser`. Its value is `uid_loginkey`
and it is written **only** inside the login success path
(`inc/datahandlers/login.php:318`, reached from `member.php`'s `do_login` and
the "remember me" path in `usercp.php`) — a guest structurally cannot receive
it, and MyBB's own guest test is exactly `empty($mybb->cookies['mybbuser'])`
(`inc/class_session.php:88`). Presence alone is therefore sufficient, no value
predicate needed. Because `cookieprefix` is admin-configurable, the preset keys
on the **substring** `user` anywhere in the `Cookie` header rather than a
hardcoded literal — the same prefix-agnostic technique this module's `phpbb`
preset uses for `_u`. Be aware this tier searches the whole header undelimited,
names *and* values: `user` is a short and undistinctive literal, so any cookie
whose **value** happens to contain the four bytes `user` also bypasses. That is
the correct-direction failure (a lost cache hit, never a leak), but it is a real
hit-rate cost on a site that sets such cookies — pin an exact
`cache_turbo_bypass $cookie_<prefix>mybbuser;` — plus the matching
`cache_turbo_no_store`, since a bypass skips only the lookup and still stores —
if it bites.

| Cookie (stock wire name) | Treatment | Why |
|---|---|---|
| `mybbuser` (matched as `Cookie`-header substring `user`) | **bypass** (presence) | value `uid_loginkey`, written only on login success (`login.php`, `member.php`, `usercp.php`) |
| `sid` | **ignore** | session id issued to every visitor including guests and bots (`inc/class_session.php:123`) — note the base name is `sid`, **not** `mybbsid` |
| `mybb[lastvisit]` / `[lastactive]` / `[threadread]` / `[threadsread]` / `[forumread]` / `[readallforums]` / `[announcements]` / `[referrer]` | **ignore** | guest read-tracking array, not auth (`inc/class_session.php`, `inc/functions_indicators.php`) |
| `mybbtheme` / `mybblang` | **cache key** (manual) | presentation only; set for **guests** in `global.php` when they pick a theme/language |

(With a non-empty `cookieprefix`, prepend it to each of the names above.)

> **If your board sets a `cookieprefix`, the two key cookies stop folding and
> you must declare them yourself.** The bypass rule keeps working — it matches
> the `user` suffix, so a prefix cannot hide it — but `mybbtheme` / `mybblang`
> are matched by their **exact** wire name and a prefixed board sends
> `<prefix>mybbtheme`. Nothing errors; the cache simply stops varying on theme
> and language, and every guest shares one entry, so whichever theme rendered
> first is served to all of them. Add:
>
> ```nginx
> cache_turbo_key_cookie  <prefix>mybbtheme  <prefix>mybblang;
> ```
>
> which folds with the identical length-prefixed framing the preset uses.
> Key cookies are matched exactly **on purpose**: they select which cache entry
> a request lands in, so a loose match would let any client fold a cookie of its
> own naming into the key and pick another visitor's bucket. A bypass rule can
> afford a loose match because its worst case is a needless bypass; a key rule
> cannot. This is a deliberate trade, not an oversight.

## Vhost

The PHP handler uses the original request to keep these routes outside the
cache after `try_files`. Use the deployed admin path and add private paths
introduced by URL rewrites.
See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $mybb_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:admin)(?:[/?]|$) 1;
    }

    server {
        listen 443 ssl http2;
        server_name forum.example.com;
        root /var/www/mybb;
        index index.php;

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       mybb;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $mybb_private_route;
            cache_turbo_no_store      $mybb_private_route;
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;

            # theme/lang are presentation variants, not identity — the `mybb`
            # preset already folds both into the key with length-prefixed
            # framing. Do NOT hand-write a cache_turbo_key that splices
            # $cookie_* values together: unframed concatenation lets a visitor
            # choose a cookie value that reproduces another page's key.
            cache_turbo_valid         60s;
            cache_turbo_valid         404 410 1m;
            cache_turbo_preset        balanced;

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

## Checking it works

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

```bash
# guest thread: MISS then HIT
curl -s -o /dev/null -D- https://forum.example.com/showthread.php?tid=1 \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://forum.example.com/showthread.php?tid=1 \
    | grep -i x-cache-turbo  # HIT

# a GUEST carrying the full cookie set (sid + read-tracking) must still be a
# HIT. If this says BYPASS, something is over-matching the sid cookie.
curl -s -o /dev/null -D- -H 'Cookie: sid=abc123; mybb[lastvisit]=1700000000' \
     https://forum.example.com/showthread.php?tid=1 | grep -i x-cache-turbo     # HIT

# THE ONE THAT MATTERS: a logged-in member must be BYPASS.
curl -s -o /dev/null -D- -H 'Cookie: mybbuser=42_somehash' \
     https://forum.example.com/showthread.php?tid=1 | grep -i x-cache-turbo     # BYPASS

# UCP / PM / posting: BYPASS
curl -s -o /dev/null -D- https://forum.example.com/usercp.php \
    | grep -i x-cache-turbo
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

- **Setting a `cookieprefix` is safe for this preset** — the substring `user`
  is matched anywhere in the `Cookie` header, so any prefix MyBB prepends is
  irrelevant to it. It is **not** safe for a
  hand-written `map` that hardcodes `mybbuser`; there is no default `mybb_`
  prefix, so don't assume one.
- **`sid` is not an auth cookie.** Guests have it too (base name `sid`, not
  `mybbsid`). Bypassing on it is the classic mistake and costs you the entire
  cache — the preset deliberately does not match it.
- **The `user` substring match also catches `coppauser`** (set transiently to
  `1`/`0` during COPPA registration, `member.php`) — and, because the search
  covers the whole header, any cookie whose *value* contains `user` as well.
  The `coppauser` case only causes a harmless
  extra bypass for a guest mid-registration — that flow lives under the already
  never-cached `/member.php` surface, so there is no correctness or cache-hit
  impact in practice.
- **`Set-Cookie` responses are never stored** and `Authorization` requests are
  never cached, regardless of preset.

## PHP settings / gotchas

MyBB-specific notes that interact with the nginx cache layer:

- **`mybbuser` is the one load-bearing signal.** Presence of this cookie (base
  name fixed in code, value `uid_loginkey`) is the whole guest/member split —
  MyBB itself keys logged-in state off `empty($mybb->cookies['mybbuser'])`. Never
  bypass on `sid`; that is issued to everyone.
- **The `mybb[...]` cookie array + `sid` are noise, not identity.** `sid` is the
  visitor session, `mybb[lastvisit]`, `[lastactive]`, `[forumread]`,
  `[threadread]`, `[readallforums]`, `[announcements]`, `[referrer]` are guest
  read-tracking. They must never move the cache key or trigger a bypass.
- **ACP (`/admin/`) must never be cached.** The Admin CP authenticates with its
  own `adminsid` cookie (`SameSite=strict`, `admin/index.php`), separate from the
  front-end login. The preset already lists `/admin/` as a bypass URI, but the
  ACP directory is renameable via `$config['admin_dir']` in `inc/config.php`
  (default `admin`) — if you renamed it, add a matching `cache_turbo off;`/bypass
  for the new path yourself.
- **Cookie name is fixed; domain/path/prefix are not.** `mybbuser`/`sid`/
  `mybb[...]`/`mybbtheme`/`mybblang` base names are hardcoded, but three board
  settings reshape the wire cookies: `cookieprefix` (prepended to all, default
  empty), `cookiedomain` and `cookiepath` (Admin CP → Configuration → Cookies and
  HTTP). A board that sets a prefix shifts every name — re-derive the key/bypass
  accordingly.
- **MyBB's datacache is a different layer.** `$config['cache_store']` in
  `inc/config.php` (default `db`; also `files`, `memcache`, `memcached`, `apc`,
  `xcache`, `redis`) is MyBB's *internal* datacache for board settings, forums,
  usergroups, etc. With `files` it lives under the `cache/` directory
  (`diskCacheHandler`). It is unrelated to and does not replace the nginx
  full-page cache — the two operate independently; do not expect one to invalidate
  the other.
- **opcache.** Enable `opcache.enable=1` with a realistic
  `opcache.memory_consumption` (128–256 MB) and `opcache.max_accelerated_files`
  ≥ 16000 — MyBB plus plugins is a large file set. In production set
  `opcache.validate_timestamps=0` and flush opcache on deploy/upgrade, since the
  ACP writes compiled templates/settings to PHP files (`inc/settings.php`,
  cached templates) that opcache would otherwise serve stale.
- **`memory_limit`.** 128 MB is the practical floor for the front controller;
  large boards, big plugin sets, and ACP operations (backup, theme import)
  benefit from 256 MB.
- **`max_execution_time` for the task runner.** MyBB's scheduled tasks run
  through `task.php` (web-cron or a real cron hitting the URL / CLI). Long jobs —
  pruning, backups, mailouts — can exceed the default 30 s; give the PHP-FPM pool
  (or CLI) that serves `task.php` a longer `max_execution_time`. `task.php` is a
  never-cache surface; the preset lists `/task.php` as a bypass URI (it runs the
  scheduled tasks and returns a gif), like `/admin/`.

## See also

- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/phpbb.md`](phpbb.md) — same suffix-match technique, but phpBB needed
  a value predicate where MyBB doesn't
- [`docs/README.md`](README.md) — all presets
