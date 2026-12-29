# vBulletin + cache-turbo

_Last researched: 2026-11-07_

Caching a vBulletin board — current
[vBulletin 6](https://www.vbulletin.com/en/vbulletin-6.html), vBulletin 5
Connect, and the vB4/vB3 legacy line. Vendor documentation identifies `userid`,
`password`, and `sessionhash` as
[logged-in user cookies](https://forum.vbulletin.com/articles/support-documents/reference/4463793-vbulletin-cookies),
but vBulletin is
closed-source and its current download is member-only. Before enabling caching
on vBulletin 6, run the anonymous and authenticated checks below and confirm the
same cookies are present. See the
[prefix note](#the-cookie-prefix-and-the-underscore) — the underscore in `bb_`
is not universal. Closed-source commercial PHP means this cannot receive the same
source-level verification as the open-source presets.

- [The short version](#the-short-version)
- [Why presence/non-empty is safe here](#why-presencenon-empty-is-safe-here)
- [Vhost](#vhost)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend vbulletin;
```

## Why presence/non-empty is safe here

`bbuserid` and `bbpassword` are the load-bearing signal, and they carry a
**deployment prerequisite**. They are written on login and removed on logout,
but in vBulletin 4 `set_authentication_cookies()` writes them
(`includes/functions_login.php:136-143`) **only when "Remember Me" is ticked**;
the control-panel login writes them too. A stock member who logs in **without
Remember Me** carries only the guest-issued `bbsessionhash`, which the preset
cannot use (see below), so that member is invisible to the registry and their
pages can be cached and served to strangers. No registry row can fix this. Make
one of these true on every install:

- the board sets an `imloggedin`-style login flag (a plugin or a template
  cookie; the preset matches `imloggedin` == `yes` under any prefix), or
- a local `cache_turbo_bypass` plus `cache_turbo_no_store` rule keys on
  whatever your board sets for every logged-in member, or
- Remember Me is forced on.

The vB4 evidence is from third-party copies of vBulletin 4.1.11 and the
`ibvbboost` plugin, not vBulletin's own site (closed source); vBulletin 5/6 is
vendor-attested and unverified at 2026-11-07. Where the cookies are present,
presence/non-empty-value alone is sufficient; no value-split trick needed.
(`bbimloggedin=yes` also appears in some LiteSpeed/nginx guest-cache configs as
an extra login flag; the `ibvbboost` plugin sets it at login. A
[vBulletin staff response](https://forum.vbulletin.com/forum/vbulletin-5-connect/support-issues-questions/4027789-question-about-remember-me-cookies-and-having-to-log-in-over-and-over)
identifies it as specific to vbulletin.com's own Varnish setup, not a stock
product cookie — treat it as a
harmless extra match, not the primary signal.)

| Cookie | Treatment | Why |
|---|---|---|
| `bbuserid` / `bbpassword` (suffix `userid`/`password`) | **bypass** (non-empty) | set only on login, removed on logout |
| `bbimloggedin` == `yes` | **bypass** | not a stock cookie: set at login by the third-party `ibvbboost` plugin and used by vbulletin.com's own cache; the usual way to cover non-Remember-Me logins |
| `bbsessionhash` | **ignore** | session tracking for every visitor including guests |
| `bb_languageid`, `bb_userstyleid` (exact names) | **cache key** | presentation, not identity; the earlier `bb_language` name does not exist in vBulletin and folded nothing |
| `bblastvisit` / `bblastactivity` | **ignore** | presentation, but per-visit timestamps: keying on them would give every visitor a private entry their own next request invalidates, and let anyone mint unlimited keys to force eviction |

### The cookie prefix, and the underscore

vBulletin builds each cookie name by concatenating the configured prefix onto a
bare base name (`userid`, `password`, `sessionhash`, …) with **no separator**.
The stock prefix is `bb`, so the names on the wire are `bbuserid`,
`bbpassword`, `bbsessionhash` — *no underscore*. This is what vB3.8-era and
vB5 Connect installs actually send, and what LiteSpeed's own vBulletin
guest-cache recipe matches (`RewriteCond %{HTTP_COOKIE} !bbuserid=`). The
`bb_userid` spelling seen on many vB4 boards comes from the prefix itself being
set to `bb_`, not from a different naming scheme — either way the underscore is
part of the *prefix*, not a fixed separator, so do not assume it is there.

Because the prefix is operator-controlled, the rule matches the **suffix**
`userid`/`password`/`imloggedin`, not a hardcoded `bb_` literal — so it covers
`bbuserid`, `bb_userid` and any other prefix equally. A rare full manual rename
of the base cookie name itself (not just the prefix) still evades it — same
caveat class as any other admin-configurable name in this registry.

## Vhost

The PHP handler uses the original request to keep these routes outside the
cache after `try_files`. Use the deployed control-panel paths and add your
release’s private clean routes.
See [private routes](README.md#keep-private-routes-outside-the-cache).

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    map $request_uri $vbulletin_private_route {
        # Keep encoded or non-canonical paths outside this cache.
        ~^[^?]*(%|//|/\.\.?(/|\?|$)) 1;
        default 0;
        ~^/(?:admincp|modcp)(?:[/?]|$) 1;
    }

    server {
        listen 443 ssl http2;
        server_name forum.example.com;
        root /var/www/vbulletin;
        index index.php;

        location / {
            try_files $uri $uri/ /index.php?$args;
        }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       vbulletin;
            # These lists replace inherited predicates; repeat any custom
            # parent cookie or access guards here as well.
            cache_turbo_bypass        $vbulletin_private_route;
            cache_turbo_no_store      $vbulletin_private_route;
            # Preserve the original URL after try_files redirects to index.php.
            cache_turbo_key           $host$request_uri;

            # Keep cookie values out of the base key above: the `vbulletin`
            # preset folds the exact `bb_languageid` and `bb_userstyleid` cookies into it with
            # length-prefixed framing. Do NOT hand-write a replacement that
            # splices $cookie_* values together — unframed
            # concatenation lets a visitor choose a cookie value that reproduces
            # another page's key.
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
curl -s -o /dev/null -D- https://forum.example.com/showthread.php?t=1 \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://forum.example.com/showthread.php?t=1 \
    | grep -i x-cache-turbo  # HIT

# a GUEST carrying only bbsessionhash must still be a HIT.
# (use bb_sessionhash instead if your install's prefix is "bb_")
curl -s -o /dev/null -D- -H 'Cookie: bbsessionhash=abc123' \
     https://forum.example.com/showthread.php?t=1 | grep -i x-cache-turbo     # HIT

# THE ONE THAT MATTERS: a logged-in member must be BYPASS.
curl -s -o /dev/null -D- -H 'Cookie: bbuserid=42; bbpassword=somehash' \
     https://forum.example.com/showthread.php?t=1 | grep -i x-cache-turbo     # BYPASS

# UCP / PM / admin: BYPASS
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

- **Closed-source, community-corroborated.** No source read is possible;
  confirmed against forum threads and a production LiteSpeed caching config,
  not vBulletin's own code.
- **A full manual cookie rename (not just the `bb` prefix)** evades the
  suffix match. Rare, but possible.
- **The presentation-key cookies are exactly `bb_languageid` and `bb_userstyleid`.** Unlike the auth
  predicates, this key-cookie name does not follow the configured prefix. If
  your board emits a differently named language/style cookie, add that exact
  name with `cache_turbo_key_cookie` or disable the selector; otherwise two
  presentation variants can share an entry.
- **`bbsessionhash` is not a reliable auth cookie** — guest sessions on older
  lines and some configurations carry it too. Bypassing on it is a safe failure
  direction, but can zero the hit rate; verify it with the anonymous check.
- **`Set-Cookie` responses are never stored** and `Authorization` requests are
  never cached, regardless of preset.

## PHP settings / gotchas

vBulletin-specific things that bite around a full-page cache:

- **The cookie prefix is configurable, in `config.php` — not the AdminCP.**
  Default is `bb` (cookies land as `bbuserid`, `bbpassword`, …; the prefix is
  concatenated with no separator). It is set per-install as
  `$config['Misc']['cookieprefix']` in **`config.php`**. The AdminCP page
  *Settings > Options > Cookies and HTTP Header Options* is a different thing —
  it controls cookie **path, domain and session timeout**, not the prefix, so
  don't go looking for it there. The preset matches on the `userid`/`password`
  **suffix** rather than a hardcoded `bb_`, so a changed prefix still works —
  but a full manual rename of the base cookie name would need the key/bypass
  rules updated to match.
- **`bbuserid` + `bbpassword` are the member signal.** Their presence means a
  logged-in user and must bypass; a guest carries only `bblastactivity`,
  `bblastvisit`, `bbsessionhash`. Never bypass on `bbsessionhash` — guests
  have it too, and doing so zeroes the hit rate.
- **`/admincp` and `/modcp` must never be cached.** These are logged-in-only
  admin/moderator surfaces (the admin session rides a separate `bbcpsessionhash`
  cookie — again prefix + base name, so `bb_cpsessionhash` on a `bb_`-prefixed
  install). The preset has an `/admincp/` URI row but no `/modcp/` row; the
  vhost map covers both control panels in the PHP handler. Apply the same
  treatment to login, registration, private messaging and user control-panel
  routes if your release serves them through clean URLs.
- **vBulletin's datastore is not the nginx layer.** vB caches its own settings,
  permissions, usergroups, and phrases in an internal *datastore* (DB rows or
  memcached). That is unrelated to the nginx full-page cache and does **not**
  invalidate it — a datastore rebuild after a settings change won't purge stale
  guest pages, so keep `cache_turbo_valid` short or purge via `/_cache` on
  content updates.
- **Modern vBulletin is heavy**, so guest full-page caching at nginx is high
  value — it is exactly the uncached guest `showthread.php`/`forumdisplay.php` renders
  (many DB queries + template assembly each) that the cache removes from PHP-FPM.
- **opcache** — enable it; vBulletin has a large PHP surface and opcache is a
  big win on the requests that still reach PHP (members, POSTs).
- **`memory_limit`** — vB5 is memory-hungry; 256M is a sane floor, and the
  AdminCP / upgrade scripts want more (upgrade guidance runs to 512M+).
- **`max_execution_time`** — vBulletin's scheduled-task (cron) runner is
  triggered off page loads; keep it high enough (e.g. 300s) that a heavy
  scheduled task doesn't time out. Those requests carry member cookies and
  bypass the cache anyway.

## See also

- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend)
- [`docs/invision.md`](invision.md) — the other closed-source commercial forum
- [`docs/README.md`](README.md) — all presets
