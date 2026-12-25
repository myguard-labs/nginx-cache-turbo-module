# XenForo + cache-turbo

_Last researched: 2026-09-01_

Full-page caching a XenForo (XF2) board: what to cache, what to bypass, what to
put in the key, and a copy-paste vhost with the Redis L2 tier wired up.

- [The short version](#the-short-version)
- [Why not just key on the session cookie?](#why-not-just-key-on-the-session-cookie)
- [Cookies: bypass vs key](#cookies-bypass-vs-key)
- [Vhost: page cache only](#vhost-page-cache-only)
- [Vhost: page cache + Redis L2 (shared across a fleet)](#vhost-page-cache--redis-l2-shared-across-a-fleet)
- [Vhost: full hit rate with the LiteSpeed plugin (lscache-xf2)](#vhost-full-hit-rate-with-the-litespeed-plugin-lscache-xf2)
- [Board in a subdirectory](#board-in-a-subdirectory)
- [XenForo's own object cache (Redis) — a different thing](#xenforos-own-object-cache-redis--a-different-thing)
- [Purging on new posts](#purging-on-new-posts)
- [Checking it works](#checking-it-works)
- [Gotchas](#gotchas)
- [PHP settings / gotchas](#php-settings--gotchas)

## The short version

```nginx
cache_turbo         ct;
cache_turbo_backend xenforo;
```

`cache_turbo_backend xenforo` auto-skips the dynamic surfaces — the auth flows,
the admin CP, the installer, the REST API (`/api/`), `/account`, DMs, `/misc` —
and bypasses any request carrying `xf_session`, `xf_user`, `xf_session_admin` or
`xf_lscxf_logged_in`, or the per-session CSRF token as the `_xfToken` query arg.

It also **value-keys the presentation cookies for you** — `xf_style_id`,
`xf_style_variation` (XF 2.3 light/dark) and `xf_language_id` are folded into the
cache key automatically, so a dark-theme visitor gets their own shared entry
rather than being dropped from the cache. You no longer need to spell those out
in `cache_turbo_key`; the preset appends them to the explicit base key. Tested
against the official
[XenForo 2.3.12 release](https://xenforo.com/community/threads/xenforo-2-3-12-released.239021/),
the current stable line; its changes do not alter these cookie or route rules.

`xenforo` is opt-in and must be named, like the WordPress, WooCommerce
and Joomla presets. Its URI prefixes are generic English words (`/login`,
`/register`, `/misc`) that a non-forum site can legitimately serve as cacheable
pages, so folding it into the union would punch holes in unrelated sites' caches.
Name it explicitly.

## Read this first: stock XenForo has NO login-only cookie

This is the awkward, load-bearing fact about caching XenForo, and an earlier
version of this preset got it wrong and **leaked**.

**`xf_user` is not the login cookie. It is the *remember-me* cookie.**
`ControllerPlugin/Login.php` calls `completeLogin($user, $remember)` and only mints
`xf_user` inside `if ($remember)`. So any member who does **not** tick "Stay logged
in" — types password, clicks Log in, leaves the box alone — carries **no `xf_user`
at all**. They carry only `xf_session`.

Whether that box ships ticked or unticked varies by XenForo version, style, and
admin configuration, so **do not build the rule on the default**: as long as *some*
members log in without it, `xf_user` cannot be your login signal.

The old preset matched `xf_user` and `xf_session_admin`, and deliberately excluded
`xf_session` on the grounds that guests get one too. The result: that ordinary
member matched **no bypass rule**, their authenticated page was stored, and it was
served to strangers. A real cross-user leak, on an entirely ordinary login path.

**So `xf_session` is now in the cookie list, and it has to be.** That is the whole
trade, and it is not free:

- XF2's session is **lazy** — `Pub/App.php` only saves a session that `hasData()`.
  A clean first-time guest who stores nothing gets **no cookie** and still caches.
  This is why the rule is not an instant hit-rate zero.
- **But guests acquire sessions routinely.** *Logging out* writes `userId=0` into
  the session. A pending 2FA login writes `tfaLoginUserId`. Captcha and spam state
  write too. Any of those, and that guest is uncacheable from then on.

Net: **correct, with an unpredictable and possibly poor hit rate.** That is the
only cookie-only option that is not a leak.

> **Do not "optimise" `xf_session` back out of the cookie list.** That is the leak,
> and it is exactly how this preset shipped before. If your hit rate is
> disappointing, the fix is the plugin below — not deleting the rule.

## The fast path: a real login-only cookie

If you run **LiteSpeed's XF2 plugin** (`lscache-xf2`), you get `xf_lscxf_logged_in`
— a cookie set on **every** login regardless of "Stay logged in", and cleared on
logout. The plugin's own source carries the comment:

> *"Set custom cookie to better track logged in state when 'Stay logged in' is
> unchecked."*

A vendor writing PHP to create this cookie **is the proof** that stock XF has none.
The preset already matches it (harmlessly absent if you don't run the plugin). With
it installed you have a precise login signal, and you can then narrow the preset by
dropping the broad `xf_session` rule:

```nginx
# ONLY do this if you actually run lscache-xf2 (or an add-on that sets an
# equivalent login-only cookie). Without one, dropping xf_session re-opens the
# leak described above.
cache_turbo_backend  none;
cache_turbo_bypass   $cookie_xf_lscxf_logged_in $cookie_xf_user
                     $cookie_xf_session_admin;
# bypass alone still STORES — the no_store is what keeps the member's page out:
cache_turbo_no_store $cookie_xf_lscxf_logged_in $cookie_xf_user
                     $cookie_xf_session_admin;
```

The same applies to any add-on of your own that sets a login-only cookie: XF gives
you no way to tell a member from a guest by cookie name, so if you want both safety
and a good hit rate, **something has to mint that cookie.**

## Why not just key on the session cookie?

The tempting one-liner is to add the session cookie to the cache key, so that
"the login page areas are still cached":

```nginx
# WRONG.
cache_turbo_key $host$request_path$cookie_xf_session$cache_turbo_normalized_args;
```

This does not do what it looks like it does. Two separate problems:

1. **It doesn't share anything.** A per-session component in the key mints a
   *distinct cache entry per visitor*. Nobody ever hits anybody else's entry, so
   the hit rate on those pages collapses to roughly zero — you've replaced a
   cache with a very elaborate memory leak, and the LRU churn evicts the
   genuinely shared pages that were working fine.

2. **It still stores authenticated HTML.** Bypass means *never captured*. A
   per-session key means captured, just filed under a longer name. The moment the
   origin forgets a `private` on some page, or an add-on renders a member's DM
   preview into a "shared" template, that response is sitting in the cache. The
   key doesn't protect you; not storing it does.

The rule: **key on the *variant*, bypass the *identity*.** A variant (theme,
language) changes how a page is rendered but the page is still shared by
everyone who picked that variant. An identity (who you are logged in as) is not
shared with anyone, ever.

## Cookies: bypass vs key

| Cookie | Treatment | Why |
|---|---|---|
| `xf_user` | **bypass** | persistent login cookie — an authenticated member |
| `xf_session_admin` | **bypass** | admin-CP session — a **separate** cookie from `xf_session` (separate table, fixed 1h lifetime, path `/`). It is **not** redundant with `xf_session`: the two sessions expire independently, so an admin whose public session lapsed while the ACP session is live sends `xf_session_admin` **alone** on a public URL. Drop it and that admin's page gets cached and served to everyone. |
| `xf_session` | **bypass** | issued to **guests too**, but it is the ONLY cookie an ordinary (non-remember-me) member carries — see the section above. Bypassing costs hit rate; it is the leak-free floor. |
| `xf_style_id` | **cache key** (auto) | selected style on a **multi-style** board. Shared, not private. |
| `xf_style_variation` | **cache key** (auto) | XF 2.3's light/dark **variation** within a style — a *different* cookie from `xf_style_id`. It is set **server-side**: the picker POSTs the choice to XF's `misc/style-variation` controller, which writes the cookie via the PHP `Response::setCookie()` path (JS only sends the request). A 2.3 board with dark mode enabled needs both keyed. |
| `xf_language_id` | **cache key** (auto) | selected language on a multi-language board. |
| `xf_consent` | **ignore** (see note) | cookie-consent choice; guest-set. It *does* change embed HTML (a consent placeholder replaces a third-party embed until accepted), so it is a real variant — but the preset does **not** key on it, because that fragments the cache on every embed-bearing page. Add it yourself only if you must — see below. |
| `xf_csrf` | **ignore** | CSRF cookie, paired with the `_xfToken` request param — both are required for CSRF validation (XF kept the token even after adding SameSite=Lax cookies, as defence in depth). It is **guest-acquired**, like `xf_session`: any form-bearing page (login, register, captcha) mints it, so it is **not** a login signal and matching it as one would be wrong. The preset bypasses the `_xfToken` *query arg*, not this cookie. |
| `xf_tfa_trust` | **ignore** | two-step-verification "trust this device" cookie (persists ~45 days). Set only *after* a 2FA member ticks "trust this device", and it **survives logout** — so it is neither a reliable login nor a guest signal, and is deliberately not matched. Do not add it to `cache_turbo_bypass` as a login proxy: it would bypass a trusted-device guest for weeks while missing the members who never trusted a device. |

The three `xf_style_*` / `xf_language_id` rows are marked **(auto)** because the
`xenforo` preset now folds their **value** into the cache key for you (tier-3
key-cookies, the same engine `magento` and `shopware6` use for their vary
cookies). You do **not** need to name them in `cache_turbo_key` — the preset
folds them into the key after the configured base expression is evaluated.

### The `xf_` prefix is configurable — check yours

Unlike the `phpbb`, `drupal` and `invision` presets, which match a suffix, the
`xenforo` preset matches these cookie names **as literals**, `xf_` prefix
included. That prefix is not fixed: it is `$config['cookie']['prefix']` in
`config.php`, default `'xf_'`, and XF concatenates it onto bare base names
(`session`, `user`, `csrf`, …) when the cookie is written. An operator who has
set a different prefix gets `myprefix_session` on the wire, **no bypass rule
fires, and authenticated pages are stored and served to strangers** — the exact
leak the `xf_session` section above exists to prevent. Confirm with
`grep -A5 "'cookie'" /path/to/xenforo/src/config.php` before trusting the
preset; if it was changed, add your own
`cache_turbo_bypass` **plus** `cache_turbo_no_store` on the real names (the
bypass alone still stores the member's page).

This is the same split [LiteSpeed's XenForo cache
plugin](https://docs.litespeedtech.com/lscache/lscxf/installation/) makes: its
`.htaccess` bypasses on `xf_lscxf_logged_in` / `xf_user` / `xf_session_admin` and
*varies* the public cache on `xf_style_id` + `xf_language_id`
(`E=...,xf_style_id,xf_language_id`). We match that and add `xf_style_variation`,
which post-dates that addon's rules (it is a 2.3 cookie).

### Keying on cookie-consent (optional)

If your board embeds third-party media and you want guests who *accepted* cookies
to share a separate cached page from those who haven't (rather than both hitting
one entry), add `xf_consent` to the key yourself — it is left out of the preset
on purpose because it doubles the entry count on every embed-bearing page:

```nginx
cache_turbo_key_cookie xf_consent;   # value-keyed, same as the preset's own
```

## Vhost: page cache only

Board at the domain root, PHP-FPM behind it.

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone name=ct 256m;

    # try_files rewrites clean XF routes to /index.php before cache-turbo runs.
    # Preserve the preset's private-route tier using the original request URI.
    map $request_uri $xf_private_route {
        default 0;
        ~^/(?:admin\.php|install|api|login|logout)(?:[/?]|$) 1;
        ~^/(?:lost-password|register|account|misc)(?:[/?]|$) 1;
        ~^/(?:conversations|direct-messages)(?:[/?]|$) 1;
    }

    server {
        listen 443 ssl http2;
        server_name forum.example.com;
        root /var/www/xenforo;
        index index.php;

        # XF's front controller: everything that isn't a real file is a route.
        location / {
            try_files $uri $uri/ /index.php?$uri&$args;
        }

        # Never let the internals be served or cached.
        location ~ ^/(internal_data|library|src)/ { internal; }

        location ~ \.php$ {
            cache_turbo               ct;
            cache_turbo_backend       xenforo;

            # The preset value-keys xf_style_id / xf_style_variation /
            # xf_language_id for you, so the base key only needs the original
            # request URL — the theme/language variants still get their own
            # entries. (Older docs
            # spelled $cookie_xf_style_variation into the key by hand; you can
            # drop that now.)
            cache_turbo_key           $host$request_uri;
            cache_turbo_bypass        $xf_private_route;
            cache_turbo_no_store      $xf_private_route;

            cache_turbo_valid         60s;        # guests see a page at most 60s old
            cache_turbo_valid         404 410 1m; # negative caching
            cache_turbo_preset        balanced;   # SWR window: stale served while one refresh runs

            # XF sends `Cache-Control: private` on a lot of guest-visible pages.
            # The preset already defaults this to `honor`; pin it to `respect` so
            # cache_turbo_valid drives the TTL and CC only gates storage.
            cache_turbo_cache_control respect;

            # Belt and braces on top of the preset: never store a response that
            # sets a cookie, and never store for a request with a member cookie.
            cache_turbo_no_store      $cookie_xf_user;

            include                   fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass  unix:/run/php/php-fpm.sock;
        }

        # Static assets: let nginx serve them, no point caching in shm.
        location ~* \.(css|js|png|jpe?g|gif|webp|svg|woff2?)$ {
            cache_turbo off;
            expires 30d;
            access_log off;
        }

        # Admin endpoint — purge + stats. NEVER public.
        location = /_cache {
            cache_turbo_admin on;
            allow 127.0.0.1;
            allow 10.0.0.0/8;
            deny  all;
        }
    }
}
```

## Vhost: page cache + Redis L2 (shared across a fleet)

Same as above, plus a shared L2 so several front-ends share one cache and a cold
box isn't cold. L1 (shm, per box) is checked first; only an L1 miss touches
Redis. Add to the `http` block:

```nginx
http {
    cache_turbo_zone  name=ct 256m;

    # Shared L2. Inherited by every server/location below.
    cache_turbo_redis redis://10.0.0.5:6379/0 prefix=xf: timeout=250ms
                      keepalive=32 keepalive_timeout=60s;

    # TLS to a managed Redis instead:
  # cache_turbo_redis rediss://redis.internal:6380/0
  #                   keepalive=32 keepalive_timeout=60s;
    ...
}
```

Nothing in the `location` block changes — the L2 is transparent. Use a distinct
`prefix=` per site if the Redis instance is shared, so two boards don't collide.

> **Give the page cache its own Redis DB (or instance).** Do not point
> `cache_turbo_redis` at the same DB XenForo uses for its own object cache (see
> below) — a `?all=1` purge here would blow away XF's internal cache too. Use a
> different DB number (`/0` vs `/1`), or a different `prefix=`, or both.

## Vhost: full hit rate with the LiteSpeed plugin (`lscache-xf2`)

If you run **LiteSpeed's XF2 plugin**, `xf_lscxf_logged_in` is set on **every**
login (not just remember-me) and cleared on logout — a real login-only signal.
That lets you **drop the broad `xf_session` bypass**, so a guest who merely
touched a form (logged out, tripped 2FA, hit a captcha) still caches. Big
hit-rate win over the stock-XF preset, and still leak-free — *as long as the
plugin is actually running*.

The `xenforo` preset can't do this: it always bypasses `xf_session` (the
stock-XF safe floor, and there is no stock login cookie to replace it with). So
set `cache_turbo_backend none` and hand-build the rules, **omitting**
`xf_session`:

```nginx
load_module modules/ngx_http_cache_turbo_module.so;

http {
    cache_turbo_zone     name=ct 256m;

    map $request_uri $xf_private_route {
        default 0;
        ~^/(?:admin\.php|install|api|login|logout)(?:[/?]|$) 1;
        ~^/(?:lost-password|register|account|misc)(?:[/?]|$) 1;
        ~^/(?:conversations|direct-messages)(?:[/?]|$) 1;
    }

    server_tokens        off;
    fastcgi_buffers      16 16k;
    fastcgi_buffer_size  32k;
    fastcgi_read_timeout 60s;

    server {
        listen 443 ssl http2;
        server_name forum.example.com;
        root /var/www/xenforo;
        index index.php;

        add_header X-CT-Status $cache_turbo_status always;

        location / {
            try_files $uri $uri/ /index.php?$uri&$args;
        }
        location ~ ^/(internal_data|library|src)/ { internal; }

        location ~ \.php$ {
            cache_turbo               ct;

            # NOT `cache_turbo_backend xenforo` — that bypasses xf_session. With
            # lscache-xf2 we have a real login cookie, so we build the rules by
            # hand and OMIT xf_session for the hit rate.
            cache_turbo_backend       none;
            cache_turbo_cache_control honor;   # preset would imply this; keep it
            cache_turbo_key           $host$request_uri;
            cache_turbo_bypass        $xf_private_route;
            cache_turbo_no_store      $xf_private_route;

            cache_turbo_preset        balanced;
            cache_turbo_valid         60s;
            cache_turbo_valid         301 302 308 1h;
            cache_turbo_valid         404 410 1m;

            # bypass on the TRUE login signals only (no xf_session):
            #   xf_lscxf_logged_in — set on every login by lscache-xf2
            #   xf_user            — remember-me
            #   xf_session_admin   — admin CP session (independent lifetime)
            #   _xfToken           — per-session CSRF token on GET links
            cache_turbo_bypass        $cookie_xf_lscxf_logged_in
                                      $cookie_xf_user
                                      $cookie_xf_session_admin
                                      $arg__xfToken
                                      $http_authorization;

            # NOTE: $arg__xfToken is nginx's own lookup, and it is weaker than
            # the preset's. It splits on '&' only, takes the first occurrence,
            # and does no decoding, so "?%2ExfToken=…" (PHP folds '.' and ' '
            # in a $_GET key to '_') and "?_xfToken=&_xfToken=…" — where the
            # empty first value leaves the bypass variable empty while PHP
            # routes on the LAST one — both slip past it.
            # `cache_turbo_backend xenforo;` handles all of those; prefer it
            # over hand-written $arg_ rules wherever you can.

            # $xf_private_route above covers the preset's clean-path list using
            # the original URL; a bypass_uri here would see /index.php.

            # value-key the presentation variants (the preset does this itself):
            cache_turbo_key_cookie    xf_style_id xf_style_variation
                                      xf_language_id;

            # never STORE a response that still carries a login cookie:
            cache_turbo_no_store      $cookie_xf_lscxf_logged_in
                                      $cookie_xf_user
                                      $cookie_xf_session_admin
                                      $http_authorization;

            cache_turbo_lock          on;
            cache_turbo_lock_timeout  5s;
            cache_turbo_lock_ttl      5s;
            cache_turbo_background_update on;
            cache_turbo_max_size      2m;

            include                   fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param HTTPS on;
            fastcgi_pass  unix:/run/php/php-fpm.sock;
        }

        location ~* \.(css|js|png|jpe?g|gif|webp|svg|woff2?)$ {
            cache_turbo off;
            expires 30d;
            access_log off;
        }

        location = /_cache {
            cache_turbo_admin ct;
            cache_turbo_purge on;
            allow 127.0.0.1;
            deny  all;
        }
    }
}
```

> **This is safe ONLY while lscache-xf2 runs.** Disable or remove the plugin and
> an ordinary (non-remember-me) login carries only `xf_session` — which this
> config no longer bypasses — so an authenticated page gets cached and served to
> strangers. If you can't guarantee the plugin stays enabled, use
> `cache_turbo_backend xenforo;` (it keeps the `xf_session` floor at a lower hit
> rate). Add the Redis L2 block from the previous section if you run a fleet.

## Board in a subdirectory

If the board lives at `/forums/` rather than the root, every URI prefix in the
preset shifts. The preset's prefixes are matched against the **full** `r->uri`,
anchored at byte 0: a board at `/forums/` serves `/forums/login`, which does
*not* start with `/login`, so the preset's `/login` prefix never matches it.

**Scoping the `location` does not fix this.** A `location` decides which
requests reach the module; it does not rewrite `r->uri`, so the preset still
sees `/forums/login` and still fails to match. Tell the module where the board
is mounted instead:

```nginx
location /forums/ {
    try_files $uri $uri/ /forums/index.php?$uri&$args;
}

location ~ ^/forums/.*\.php$ {
    cache_turbo                ct;
    cache_turbo_backend        xenforo;
    cache_turbo_backend_prefix /forums/;   # rebase before the preset URI tier
    ...
}
```

With the mount declared, `/forums/login` is rebased to `/login` for the URI
comparison and every preset prefix matches again. Without it the board gets
**zero** URI-rule coverage — the admin CP included. So on a subdirectory install
the directive is required for *automatic* preset URI rebasing; the only supported
way to skip it is to replace that coverage by hand, as below.

If you would rather not declare the mount, the alternative is to spell the
mounted paths out yourself:

```nginx
location ~ ^/forums/ {
    cache_turbo         ct;
    cache_turbo_backend xenforo;                # still catches the xf_user cookie
    cache_turbo_bypass   $subdir_dynamic;       # ...and the shifted URIs
    cache_turbo_no_store $subdir_dynamic;       # bypass alone still STORES
}
```

with, in `http`:

```nginx
map $uri $subdir_dynamic {
    default                                  "";
    "~^/forums/(admin\.php|install/|api/|login|logout|lost-password|register|account|conversations|direct-messages|misc)"  "1";
}
```

The cookie half of the preset (`xf_user`, `xf_session_admin`) is path-independent
and keeps working regardless — so even if you skip the map, a logged-in member is
never served or stored from cache. The map only covers the *anonymous* hits on
those URIs.

## XenForo's own object cache (Redis) — a different thing

Worth separating, because "caching" means two things here and they don't overlap:

| Layer | What it holds | Configured where |
|---|---|---|
| **cache-turbo** (this module) | rendered **HTML pages**, in nginx, for guests | this vhost |
| **XenForo object cache** | XF's internal data (templates, phrases, permissions), in Redis/APCu, for *every* request incl. members | XF's `src/config.php` |

They are complementary: the object cache makes the *origin* fast (which is what
members and cache-turbo misses hit), and cache-turbo means guests don't reach the
origin at all. Turn both on.

XF's object cache is configured in `src/config.php`, not in nginx — e.g. with
Redis via the `Cm_Cache_Backend_Redis` provider:

```php
$config['cache']['enabled'] = true;
$config['cache']['provider'] = 'Redis';
$config['cache']['config'] = [
    'server'   => '10.0.0.5',
    'port'     => 6379,
    'database' => 1,          // NOT the db cache-turbo's L2 uses
];
```

Check XenForo's [cache support docs](https://xenforo.com/docs/xf2/cache/) for
the current provider list — this is XF's business, not the module's. The only
thing that matters on our side is the **database/prefix separation** noted above.

## Purging on new posts

A 60s TTL means a new post shows up to guests within a minute, which is usually
fine for a forum. If you want it immediate, purge the thread's key when a post
lands — the admin endpoint takes a key or a tag:

```bash
curl -X POST 'http://127.0.0.1/_cache?key=forum.example.com/threads/some-thread.1234/'
curl -X POST 'http://127.0.0.1/_cache?all=1'    # nuke the zone (e.g. after a style change)
```

Wire it from an XF add-on listening on `post_save` if you need it automatic.
Purging after a **style/template change** is the other common one — a rebuilt
style changes every rendered page.

## Checking it works

`$cache_turbo_status` tells you what happened. Expose it while you're tuning:

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

The three that matter for XenForo:

```bash
# guest thread page: MISS then HIT
curl -s -o /dev/null -D- https://forum.example.com/threads/hello.1/ \
    | grep -i x-cache-turbo
curl -s -o /dev/null -D- https://forum.example.com/threads/hello.1/ \
    | grep -i x-cache-turbo   # HIT

# logged-in member: must always be BYPASS
curl -s -o /dev/null -D- -H 'Cookie: xf_user=1234%2Cabcdef' \
     https://forum.example.com/threads/hello.1/ \
    | grep -i x-cache-turbo       # BYPASS

# auth surface: must always be BYPASS
curl -s -o /dev/null -D- https://forum.example.com/login \
    | grep -i x-cache-turbo              # BYPASS

# REST API: must always be BYPASS (auth is the XF-Api-Key header, no cookie)
curl -s -o /dev/null -D- -H 'XF-Api-Key: xxxx' \
     https://forum.example.com/api/me/ \
    | grep -i x-cache-turbo       # BYPASS

# a GET carrying the CSRF token as _xfToken: must always be BYPASS
curl -s -o /dev/null -D- 'https://forum.example.com/whatever?_xfToken=1650000000,abc' \
     | grep -i x-cache-turbo                                                  # BYPASS

# theme variant: caches, but its OWN entry (keyed on the value)
curl -s -o /dev/null -D- -H 'Cookie: xf_style_variation=alternate' \
     https://forum.example.com/threads/hello.1/ | grep -i x-cache-turbo       # MISS then HIT
```

If a member request ever returns `HIT`, stop and fix it before going live —
that's a logged-in page being served from a shared cache. (It shouldn't: the
preset bypasses `xf_user`, and the `Set-Cookie` safety floor blocks storage
independently.)

`GET /_cache` gives you the counters; `bypasses` should track your logged-in
traffic, and the hit ratio should be dominated by guest thread/forum views.

## Origin failure: stale-if-error

By default this module can serve a stale cached copy when the origin returns 5xx; nginx turns a refused connection into a 502 and a hung one into a 504, so a dead origin is covered. If the response supplies no `stale-if-error`, `cache_turbo_keep_stale` provides the fallback window — it defaults to `24h`, and `cache_turbo_keep_stale off` removes that fallback. An honored response `stale-if-error` takes precedence, while an honored `must-revalidate` forbids stale serving. `cache_turbo_use_stale` selects which statuses count as "down" (default: every 5xx); listing any tokens replaces the default rather than extending it. Nothing was ever cached for a URL ⇒ nothing to serve; `error_page 502 503 504 /maintenance.html` is the final fallback.

```nginx
cache_turbo_keep_stale    2h;
cache_turbo_valid         60s;
```

The copy stays fresh for `60s`; if the origin starts failing after that, the expired copy keeps being served for up to `2h` (`cache_turbo_keep_stale`). Past that window, or with nothing cached at all, `error_page` is the fallback. See the README sections on [which failures count as "the origin is down"](../README.md#which-failures-count-as-the-origin-is-down) and [what outage handling cannot do](../README.md#what-outage-handling-cannot-do).

## Gotchas

- **Custom cookie prefix.** The preset assumes XenForo's default
  `$config['cookie']['prefix'] = 'xf_'`. If you changed it, `xf_user` never
  matches and **logged-in pages become cacheable** — the one failure mode that
  actually leaks. Add `cache_turbo_bypass $cookie_<yourprefix>session
  $cookie_<yourprefix>session_admin $cookie_<yourprefix>user;` **and the same
  list on `cache_turbo_no_store`** (a bypass skips only the lookup and still
  stores) to be safe, or leave the prefix at its default. All three matter: `session` is the only
  cookie an ordinary (non-remember-me) login carries, `session_admin` the admin
  session, and `user` remember-me. Bypassing `<yourprefix>user` alone leaves an
  ordinary or admin login cacheable — exactly the leak the preset prevents.
- **`/misc` is load-bearing.** It's XF's style/language picker and inline
  dispatch endpoint (`/misc/style`, `/misc/language`) — a `POST` that sets a
  cookie. Cached, it breaks the theme switcher. The preset bypasses it.
- **`/api/` is a cross-CLIENT leak if not bypassed.** XenForo's REST API
  authenticates on the `XF-Api-Key` **request header** — not a cookie, not the
  `Authorization` header — so an API client's private response carries none of
  the bypass cookies, and a URL-keyed cache would serve one client's data to the
  next. The preset bypasses `/api/` on the URI for exactly this reason. If your
  API lives somewhere non-standard, bypass that path too.
- **`_xfToken` in a GET is per-user.** XF hangs its CSRF token off some GET links
  (logout, the style-variation switcher) as `?_xfToken=...`. The preset bypasses
  any request carrying it. XF also accepts the bare `t` alias, which the preset
  does **not** match (too generic to bypass safely) — the surfaces that use `t`
  are already covered by the `/logout` and `/misc` URI rules.
- **DigitalPoint Cloudflare app** users: it sets `<prefix>logged_in` (i.e.
  `xf_logged_in`) as its login signal instead of LiteSpeed's `xf_lscxf_logged_in`.
  If you run it, add `cache_turbo_bypass $cookie_xf_logged_in;` plus
  `cache_turbo_no_store $cookie_xf_logged_in;` (the bypass alone still stores)
  and you can then
  drop `xf_session` the same way the LiteSpeed section describes.
- **`/direct-messages` vs `/conversations`.** XF 2.3 renamed the DM route to
  `/direct-messages` and permanently redirects the old `/conversations` path. The
  preset bypasses **both** — the redirect is a cacheable object you don't want
  captured under a member's session either. Keep both even on a 2.3-only board.
- **Add-ons add surfaces.** The preset covers stock XF2 routes. An add-on that
  ships its own member-only route (`/my-shop/orders`) needs its own
  `cache_turbo_bypass` **and** `cache_turbo_no_store` (or a
  `cache_turbo_bypass_uri`, which does skip storing) — the preset is a floor,
  not a security boundary.
- **`Set-Cookie` responses are never stored** regardless of preset, and a request
  with an `Authorization` header is never cached. Those floors are unconditional.
- **Two boards, one Redis.** Use distinct `prefix=` values, or `?all=1` on one
  purges the other.

## PHP settings / gotchas

XenForo-specific PHP/PHP-FPM knobs that interact with full-page caching. None of
these are module directives — they live in `php.ini` / the FPM pool — but they
change what the origin does behind the cache.

- **XF runs its own cookie session, not PHP's.** XenForo does **not** use PHP
  native sessions (`$_SESSION` / `PHPSESSID`); it stores session data in its own
  table and hands the client the `xf_session` cookie. So `session.*` php.ini
  tuning (`session.save_handler`, GC probability, `session.cookie_*`) is
  irrelevant to what you cache — the cookie you key/bypass on is `xf_*`, never
  `PHPSESSID`. It also means a guest can acquire an `xf_session` server-side
  (logout, 2FA, captcha) without any PHP session ever existing; that is the
  hit-rate trade documented above, not a PHP misconfiguration you can tune away.

- **OPcache: on, and sized for XF's file count.** XenForo strongly recommends
  the Zend OPcache (it is the single biggest origin win, and cache-turbo misses
  plus every member request hit the origin). Two XF-specific traps:
  - **File count.** A stock board plus a normal add-on set ships *thousands* of
    PHP files. The default `opcache.max_accelerated_files` (~10 000, rounded up
    to a prime like 16 229) can be exceeded, at which point OPcache starts
    evicting and hit rate on the origin collapses. Raise it to a higher prime
    (e.g. `opcache.max_accelerated_files=32531`) and give it room —
    `opcache.memory_consumption=256` (MB) or more is a reasonable starting point
    for XF with add-ons (community-reported; XF documents no exact figure, so
    watch the ACP *Server environment* report / `opcache_get_status()` and size
    to actual usage).
  - **Timestamp validation.** XF calls `opcache_reset()` itself on add-on
    install/upgrade — but that call is refused if `opcache.restrict_api` blocks
    it, and if you run `opcache.validate_timestamps=0` (common for max
    throughput) OPcache will **not** pick up changed XF/add-on files until you
    reset it or reload FPM. After an upgrade or add-on change on such a box,
    reload PHP-FPM as part of the deploy, then issue a cache-turbo `?all=1`
    purge — stale opcode behind the cache otherwise gets frozen into cached HTML.

- **`memory_limit` ≥ 128 MB, more with the image proxy / big add-on sets.**
  XenForo's own floor is ~128 MB and it will refuse to run below it. Boards that
  enable the **image proxy** or attachment thumbnailing (both decode images in
  PHP), or carry large add-ons, routinely need 256 MB+. This only bites on
  origin requests — i.e. cache-turbo misses and every member view — so a low
  limit shows up as intermittent 500s on exactly the traffic the cache can't
  absorb.

- **Rebuild-caches jobs vs the FPM timeout.** The ACP *Rebuild caches* tools and
  other long jobs call `set_time_limit(0)` in XF's `AbstractJob` to dodge
  `max_execution_time` — but under PHP-FPM that does **not** override the pool's
  `request_terminate_timeout`, so a big rebuild triggered from the ACP can still
  be killed mid-run (and XF's `jobMaxRunTime` is not FPM-timeout aware). Run
  large rebuilds from the CLI instead —
  `php cmd.php xf:rebuild-caches` / `php cmd.php xf:run-jobs --max-execution-time 0`
  — rather than raising the FPM timeout for the whole pool. Unrelated to the
  page cache, but it is the XF admin task most likely to look like a caching
  failure when it times out.

- **XF has no built-in full-page cache — that is what this module is for.** XF's
  own cache layer (registry / templates / phrases / permissions, and the
  file-based `internal_data/code_cache/`) only makes the *origin* faster; it
  never serves a whole rendered page to a guest without PHP running. cache-turbo
  is the missing full-page tier. The two are complementary and separately
  configured — see [XenForo's own object cache](#xenforos-own-object-cache-redis--a-different-thing)
  above for the Redis DB/prefix separation that keeps a `?all=1` page-cache purge
  from wiping XF's object cache.

## See also

- [README — CMS backends](../README.md#cms-backends-cache_turbo_backend) — the
  preset table and how `cache_turbo_backend` composes.
- [README — The cache key](../README.md#the-cache-key) — normalization, what
  `$cache_turbo_normalized_args` strips.
- [README — Redis L2](../README.md#redis-l2-shared-cache) — the full L2 DSN
  syntax, TLS, keepalive.
