# XenForo + cache-turbo

_Last researched: 2026-09-01_

Full-page caching for an existing XenForo (XF2) vhost. This guide covers
public-route classification, bypass rules, cache keys and a Redis L2 fragment.

- [The short version](#the-short-version)
- [Why not just key on the session cookie?](#why-not-just-key-on-the-session-cookie)
- [Cookies: bypass vs key](#cookies-bypass-vs-key)
- [Public routes on a PHP-FPM vhost](#public-routes-on-a-php-fpm-vhost)
- [Shared Redis L2](#shared-redis-l2)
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

`cache_turbo_backend xenforo` checks the current normalized URI for dynamic
surfaces, including authentication, the admin CP, the installer, the REST API
(`/api/`), `/account`, DMs and `/misc`. Apply this fragment only with the routing
checks in [Public routes on a PHP-FPM vhost](#public-routes-on-a-php-fpm-vhost).
The preset also checks for `xf_session`, `xf_user`, `xf_session_admin` and
`xf_lscxf_logged_in` cookies and the `_xfToken` query argument.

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
> disappointing, keep the stock bypass and evaluate a separate login policy
> only after verifying the plugin and route checks below.

## The fast path: a real login-only cookie

If you run **LiteSpeed's XF2 plugin** (`lscache-xf2`), you get `xf_lscxf_logged_in`
— a cookie set on **every** login regardless of "Stay logged in", and cleared on
logout. The plugin's own source carries the comment:

> *"Set custom cookie to better track logged in state when 'Stay logged in' is
> unchecked."*

A vendor writing PHP to create this cookie **is the proof** that stock XF has none.
The preset already matches that cookie. Keep the `xenforo` preset to retain
the stock `xf_session` bypass. A custom
policy using the plugin cookie requires verification that it is set for every
login and cleared on logout, and separate coverage of all private routes and
query arguments. Keep page caching disabled wherever that coverage is uncertain.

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

## Public routes on a PHP-FPM vhost

On a typical PHP-FPM vhost, `try_files` sends clean XenForo routes to a PHP
front controller. Cache Turbo evaluates the current normalized URI. If the
request already reached `/index.php`, the preset sees the front controller
path and its URI tier cannot classify the original route.

Keep `cache_turbo off;` in the generic PHP handler. Before enabling the page
cache, classify the normalized route while it is still visible and allow both
cache lookup and storage only for verified public routes. If routing passes
through an internal redirect, preserve that classification through the redirect.
Send unclassified routes and direct front-controller requests through the
uncached handler. Keep the preset's cookie and query checks on public routes.

Keep different public pages on distinct cache keys after the redirect. Base
route identity on the original request, with any required query and presentation
variants. Verify two public pages cache separately. Check that direct
front-controller requests, unclassified routes and private routes stay
uncached. Repeat those checks for every mount and after changes to routing or
add-ons.

## Shared Redis L2

Apply this fragment to the `http` block of an existing XenForo deployment
with a verified public-route policy. Each front end checks its local L1 cache
first. An L1 miss can use the shared Redis tier.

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

Keep the existing route and cache eligibility rules when adding L2. Use a
separate `prefix=` per site when boards share a Redis instance.

> **Give the page cache its own Redis DB (or instance).** Do not point
> `cache_turbo_redis` at the same DB XenForo uses for its own object cache (see
> below) — a `?all=1` purge here would blow away XF's internal cache too. Use a
> different DB number (`/0` vs `/1`), or a different `prefix=`, or both.

## Board in a subdirectory

Set `cache_turbo_backend_prefix /forums/;` alongside the `xenforo` preset for a
board mounted at `/forums/`. The prefix rebases the current normalized URI for
the preset's route comparison. While that URI is `/forums/login`, the preset
compares `/login`. A `location /forums/` block alone leaves the mount prefix in
place.

After an internal redirect to `/forums/index.php`, rebasing produces
`/index.php`. Apply the [route policy](#public-routes-on-a-php-fpm-vhost)
before the redirect. Keep lookup and storage off when the original normalized
route was unclassified.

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

For immediate invalidation after a new post, use a configured, access-controlled
[admin endpoint](../README.md#admin-endpoint-verbs). Purge the affected thread
by its cache key or tag according to your cache-key and tagging policy. Use
the endpoint's configured path and scheme.

An XF add-on can trigger that purge on `post_save`. Review the affected keys
when a style or template changes, since the change can affect many pages.

## Checking it works

`$cache_turbo_status` tells you what happened. Expose it while you're tuning:

```nginx
add_header X-Cache-Turbo $cache_turbo_status always;
```

Use a clean guest session and choose two public threads that can be cached.
Allow enough requests for the effective `cache_turbo_min_uses` threshold and
check for a hit once each thread has a stored response. Verify that each hit
returns the correct page as well as the expected `X-Cache-Turbo` status.

Use a normal test account to check logged-in traffic. In a separate clean
session, check the standard login, account and API routes and the direct
front-controller path. Verify these requests reach the application without a
shared-cache hit or a new cache entry. A location with the cache disabled may
omit `X-Cache-Turbo`.

Check that a normal XenForo request with `_xfToken` stays uncached. For a public
thread, check that two configured style or language variants fill distinct
cache entries. Repeat these checks on any subdirectory mount.

If you configured an [admin endpoint](../README.md#admin-endpoint-verbs),
request its configured path for cache counters. Requests sent through a
cache-disabled handler may be absent from the module's bypass counters.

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
  `cache_turbo_no_store $cookie_xf_logged_in;` alongside the stock preset.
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
