# cache-turbo docs

Per-application guides. The [main README](../README.md) is the reference for
every directive; these pages are the *applied* version — a working vhost, the
cookie/key decisions, and the specific ways each application can bite you.

The cross-preset [review and deployment checklist](preset-review.md) compares
all rule types, records the registry-wide verification result, and identifies
which assumptions still have to be checked on a live installation.

How the module works inside, why, and how CI checks it:
[technical-readme.md](technical-readme.md).

Internals: [stripe-seam.md](stripe-seam.md) classifies every shared-memory call
site as key-directed or zone-wide, and records what the per-stripe pool carving
(s3c) still owes before `NGX_HTTP_CACHE_TURBO_STRIPES` can exceed 1.

## CMS / application presets

One page per `cache_turbo_backend` preset:

| Preset | Guide | Protects logged-in users out of the box? |
|---|---|---|
| `wordpress` | [wordpress.md](wordpress.md) | ✅ yes (`wordpress_logged_in_*`) |
| `woocommerce` | [woocommerce.md](woocommerce.md) | ✅ yes — **implies `wordpress`** (naming it alone is safe) — plus `?wc-ajax=`, a cart fragment on *any* page URL |
| `joomla` | [joomla.md](joomla.md) | ⚠️ **partial** (`joomla_remember_me_`) — a non-remember-me login is INVISIBLE (md5 session cookie); you must still add a `cache_turbo_bypass` **+ `cache_turbo_no_store`** |
| `xenforo` | [xenforo.md](xenforo.md) | ⚠️ yes (`xf_session` + `xf_user` + `xf_session_admin`) — **stock XF has NO login-only cookie**; `xf_session` is guest-issued, so safety costs hit rate. Also bypasses `/api/` (REST, `XF-Api-Key` header) + `_xfToken`, and **value-keys** `xf_style_id`/`xf_style_variation`/`xf_language_id` |
| `discourse` | [discourse.md](discourse.md) | ✅ yes (`_t`) — and the origin sends `no-store` anyway — **plus `Api-Key`, `User-Api-Key` and `X-Shared-Session-Key` request headers, which authenticate a request with no cookie** |
| `phpbb` | [phpbb.md](phpbb.md) | ✅ yes (`*_u != 1`, matched by cookie-name suffix) — the value predicate is built into the preset |
| `drupal` | [drupal.md](drupal.md) | ✅ yes (`SESS`) — anon users DO get sessions, so the cookie rule is required; it over-matches `PHPSESSID` by design |
| `mediawiki` | [mediawiki.md](mediawiki.md) | ✅ yes (`*Token`, `*_session`) — **no URI rules: `/index.php` is the article path on a stock wiki** |
| `magento` | [magento.md](magento.md) | ✅ yes (`X-Magento-Vary`, value-keyed) — and the origin sends `no-store` on cart/checkout |
| `shopware6` | [shopware6.md](shopware6.md) | ✅ yes (`sw-cache-hash`, value-keyed; `not-cacheable` bypasses) — same engine as `magento` — **plus the five 6.7.15+ `Vary` request headers (`sw-access-key`, `sw-language-id`, `sw-currency-id`, `sw-include-seo-urls`, `sw-cache-hash`), which bypass on presence and let storefront pages be stored** |
| `ghost` | [ghost.md](ghost.md) | ✅ yes (`ghost-members-ssr`) — **plus `?uuid=`/`?key=`/`?gift=`, which auth a member or unlock paid content with no cookie**, and the `X-Ghost-Preview` request header (an unauthenticated design override) bypasses |
| `wagtail` | [wagtail.md](wagtail.md) | ⚠️ yes (`sessionid`) — **but only while nothing writes the session for guests**; fails safe |
| `kirby` | [kirby.md](kirby.md) | ⚠️ yes (`kirby_session`) — **but a `csrf()` form page cookies guests**; fails safe |
| `typo3` | [typo3.md](typo3.md) | ⚠️ yes (`fe_typo_user`, `be_typo_user`, plus the `ADMCMD_prev` workspace-preview cookie and argument) — **but the cookie names are admin-overridable via `FE/cookieName` and `BE/cookieName`**; fails **UNSAFE** |
| `invision` | [invision.md](invision.md) | ✅ yes (`ips4_loggedIn`, vendor-documented for this exact purpose) — closed-source, vendor-attested not code-verified |
| `smf` | [smf.md](smf.md) | ✅ yes (`SMFCookie`, presence-only) — guest-issued too; the ideal value predicate needs JSON/array decoding this engine doesn't do, so it costs hit rate instead |
| `vanilla` | [vanilla.md](vanilla.md) | ⚠️ legacy self-hosted only (`Vanilla=`, presence-only) — current Vanilla SaaS uses a per-site `vf_*` login-cookie name that the stock preset cannot match; configure the exact deployed name. The Bearer-authenticated `/api/` is bypassed |
| `punbb` | [punbb.md](punbb.md) | ✅ yes (`forum_cookie`/`punbb_cookie`, presence-only) — `forum_cookie` covers stock 1.4.x (incl. the installer's randomised suffix), `punbb_cookie` the legacy 1.2-era name; same engine limitation as `smf`, guest-issued too |
| `phorum` | [phorum.md](phorum.md) | ✅ yes (fixed session-cookie constants) — never guest-issued, the clean case; set `use_cookies` to "Require cookies" so `?phorum_session_v5=` URI sessions are not accepted |
| `yabb` | [yabb.md](yabb.md) | ✅ yes (`Y2Sess-`/`Y2User-`/`Y2Pass-` prefix) — per-install random suffix, but never guest-issued |
| `mybb` | [mybb.md](mybb.md) | ✅ yes (`{prefix}user` suffix) — never guest-issued |
| `vbulletin` | [vbulletin.md](vbulletin.md) | ⚠️ yes (suffixes `userid`/`password`; optional `imloggedin=yes`) — closed-source; verify on current vBulletin 6. **`bb_userid`/`bb_password` exist only after a Remember Me login**: a stock vB4 member without it carries only the guest `bb_sessionhash`, so an `imloggedin`-style login flag or a local rule is a deployment prerequisite |
| `textpattern` | [textpattern.md](textpattern.md) | ✅ yes (`txp_login_public`/`txp_login`) — default `/textpattern` admin folder; add a rule if renamed |
| `bludit` | [bludit.md](bludit.md) | ✅ yes (`BLUDIT-KEY` plus remember-me cookies) — public bootstrap is session-free |
| `spip` | [spip.md](spip.md) | ✅ yes (prefix-independent `_session`/`_admin` suffixes) — language/Ajax state bypasses conservatively |
| `bugzilla` | [bugzilla.md](bugzilla.md) | ✅ yes (both login cookies plus cookieless API/login token args) — public bug/list/report pages remain cacheable |
| `mantisbt` (`mantis`) | [mantisbt.md](mantisbt.md) | ✅ yes (prefix-independent login/state suffixes plus `PHPSESSID`, and the RSS `?key=` ARG) — custom PHP `session.name` needs a local rule |
| `plone` | [plone.md](plone.md) | ✅ yes (`__ac`, Zope session/status/language state, Volto `auth_token`) — keep Plone's own cache headers enabled |
| `umbraco` | [umbraco.md](umbraco.md) | ⚠️ yes for stock cookie names — member/back-office auth names are configurable; renamed schemes need local rules |
| `dotclear` | [dotclear.md](dotclear.md) | ⚠️ yes with stock `dcxd` session name — custom `DC_SESSION_NAME` and same-host admin paths need local rules |
| `wikijs` | [wikijs.md](wikijs.md) | ✅ yes for Wiki.js 2.x (`jwt`; untouched guests get no Express session) and 3.x (`wikiSession`, `/_api/auth` and the other `/_*` routes) |
| `redmine` | [redmine.md](redmine.md) | ✅ yes (`_redmine_session`, a hardcoded literal, + `autologin`) — **and `?key=`, `?access_token=`, `?bearer_token=` are bypass ARGs and `X-Redmine-API-Key` a bypass header**: each authenticates a request with no cookie at all |
| `flarum` | [flarum.md](flarum.md) | ⚠️ **only with "remember me"** (`flarum_remember`) — `flarum_session` is issued to every guest and is deliberately NOT matched; a login without remember-me is invisible to the cookie tier, `/api` contains most of the exposure; the guest `locale` cookie is value-keyed |
| `opencart` | [opencart.md](opencart.md) | ⚠️ defense in depth only on 4.1.0.4 — base controller ARGs are matched, method-qualified routes are not; the global origin `no-store` keeps the default safe but also prevents page-cache hits; the `currency` cookie is value-keyed |
| `nextjs` | [react.md](react.md) | ✅ yes for Auth.js/NextAuth, Clerk, Better Auth and Supabase session cookies (renamed or other libraries need a local rule) — **plus a request-header tier**: RSC/prefetch requests bypass, so App Router HTML caches while the RSC payload at the same URL never does. Also covers React Router, Gatsby and Vite (no preset) |
| `servarr` (`sonarr`, `radarr`, `lidarr`) | [servarr.md](servarr.md) | ✅ yes for Forms/OIDC login cookies (`<InstanceName>Auth`, `<InstanceName>OIDC`) — a **safety** preset: the apps serve no anonymous HTML, and the upstream `?h=` rule would otherwise let `/initialize.json` (API key) be cached; External auth needs a local bypass on the proxy SSO cookie |
| `calibre` | [calibre.md](calibre.md) | ✅ URI-only (no session cookie, no API key): `/cdb/` writes, per-user reading state, `/interface-data/init`, `/ajax-setup`, `/kosync/` (KOReader sync), `/book-get-storage`, `/book-set-storage`; with server auth on the `Authorization` floor already bypasses everything |
| `calibreweb` (`calibre-web`) | [calibreweb.md](calibreweb.md) | ⚠️ yes for `session`/`remember_token` and the private routes — **only with anonymous browsing on and no reverse-proxy header login** (cookieless auth is invisible to the cookie tier); key on `Accept-Language` |

`classicpress` is a source-verified alias for `wordpress`; `backdrop` is a
source-verified alias for `drupal`. See the addenda in [wordpress.md](wordpress.md)
and [drupal.md](drupal.md). They intentionally reuse the base preset rather than
duplicating the same registry row.

## Not an app — a framework? (Django, Laravel, Rails, …)

[frameworks.md](frameworks.md). There is **no `django` or `laravel` preset**, and
there will not be one: a framework supplies none of the three literals a preset is
made of. Laravel's session cookie is derived from `APP_NAME` (and changed from
underscore-separated in 11.x to hyphen-separated in 12/13.x) *and* is handed to
every guest unconditionally; Django's `sessionid` is only guest-free
until someone adds an anonymous cart. The guide gives you the three `curl`s that
derive the correct rule for **your** app, and the `cache_turbo_cache_control honor;`
default that is safe before you do.

If you run an *application* that is built on a framework — Discourse is Rails,
Magento is Laminas/Zend — use that app's preset above, not that page.

## WordPress caching-plugin interop

These are **not** `cache_turbo_backend` presets — there's no new backend keyword
here. Every site below still runs `cache_turbo_backend wordpress;` (or
`wordpress woocommerce`) unchanged. The question these pages answer is narrower:
*"I already run cache-turbo at the nginx layer AND one of these plugins at the WP
layer — how do I configure the plugin so the two don't double-cache, fight over
a purge, or leave a stale race?"* Each page ends in the same shape: disable the
plugin's own HTML page-cache module (cache-turbo is faster and already at the
front), keep the plugin's *other* features (minify, image opt, CDN, object
cache) since those speed up the PHP origin cache-turbo falls through to on a
MISS — genuinely complementary, not redundant.

| Plugin | Guide | Own page-cache engine on stock nginx |
|---|---|---|
| LiteSpeed Cache | [litespeed-cache.md](litespeed-cache.md) | **dormant** — LSCache needs the LiteSpeed web server or its own nginx module; on vanilla nginx only minify/image-opt/CDN/object-cache remain active |
| WP Rocket | [wp-rocket.md](wp-rocket.md) | PHP-level fallback only (no official nginx helper) — disable it |
| WP Super Cache | [wp-super-cache.md](wp-super-cache.md) | Expert/mod_rewrite mode is Apache-only and inert; Simple/PHP mode works but should be turned off |
| WP Fastest Cache | [wp-fastest-cache.md](wp-fastest-cache.md) | `advanced-cache.php` PHP-level cache — disable "Cache System", keep minify/CDN |
| W3 Total Cache | [w3-total-cache.md](w3-total-cache.md) | disable the **Page Cache** module only — Object/Database Cache, Minify, CDN are separate and worth keeping; Redis-DB-separation gotcha if both point at the same instance |
| SG Optimizer | [sg-optimizer.md](sg-optimizer.md) | Dynamic Caching is SiteGround-proxy-only — **inert off SiteGround hosting**, nothing to disable |
| Hummingbird | [hummingbird.md](hummingbird.md) | PHP-level disk cache — disable Page Caching, keep Asset Optimization/CDN |
| NitroPack | [nitropack.md](nitropack.md) | **not a local plugin at all** — an edge/CDN reverse proxy in FRONT of your nginx; cache-turbo still helps on NitroPack's MISS/bypass traffic reaching origin. Real-IP/XFF and dual-purge gotchas |
| Cache Enabler | [cache-enabler.md](cache-enabler.md) | `advanced-cache.php` PHP-level cache — disable it, WebP conversion is independent |
| Breeze | [breeze.md](breeze.md) | disk-based PHP cache; its Varnish toggle is Cloudways-proxy-only and inert off Cloudways |

Membership/paywall plugins (MemberPress, Restrict Content Pro) and WooCommerce
extensions adding cart-like state outside `/cart` are a different, still-open
class — they add genuinely new private surfaces the `wordpress`/`woocommerce`
presets' URI list can't see, not a caching-layer interop question. Not yet
covered here.

## Every preset is opt-in

Name the backends you actually run. They stack, and spaces and `|` are
interchangeable:

```nginx
cache_turbo_backend wordpress woocommerce;      # the same thing,
cache_turbo_backend wordpress|woocommerce;      # spelled three ways
cache_turbo_backend wordpress | woocommerce;
```

`cache_turbo_backend none;` means *no preset here* — it exists to switch off a
preset inherited from the `server` block for one `location`.

> **There is no `generic` / `auto` union any more, and both spellings are now a
> config error.** It used to mean `wordpress` + `woocommerce` + `joomla`, and it
> was never a safe default: it never covered every backend (`auto` on a Drupal or
> XenForo site enabled *nothing* for it), the `woocommerce` in it left
> `/wp-admin/` cacheable unless you also knew to stack `wordpress` (an add-on
> preset now **implies** its base — `woocommerce` alone enables `wordpress` — so
> that specific footgun is fixed the honest way, per-preset rather than via a
> blanket union), and the
> `joomla` in it had no usable session-cookie rule — so `auto` on a Joomla site
> *looked* like it protected logged-in users and did not. A default that is only
> correct if you already know which parts are wrong is a footgun with a friendly
> name.
>
> The error names its replacement, and nginx refuses to start rather than
> silently enabling nothing — which on an existing WordPress config would mean
> quietly caching `/wp-admin/`.

Several rows above are load-bearing:

- **`joomla` ships only a partial cookie rule.** The stable
  `joomla_remember_me_` prefix catches remembered logins, but Joomla's ordinary
  session cookie is named from a hash of the site secret and has no shippable
  substring. The preset also guards `/administrator/`; a non-remembered
  logged-in front-end user is still unprotected until you add the install's
  session-cookie bypass. See [joomla.md](joomla.md).
- **`phpbb` needs a value predicate, and now ships one.** phpBB hands `_u` /
  `_k` / `_sid` to every visitor including guests (an anonymous reader gets
  `_u=1`), so presence cannot distinguish a member. The preset suffix-matches
  the configurable `<cookie_name>_u` name and bypasses when its value is not
  `1`. A `_sid` presence rule would instead zero the guest hit rate. See
  [phpbb.md](phpbb.md).
- **`drupal` ships the `SESS` cookie rule.** Drupal names its session cookie
  `SESS<hash>` (and `SSESS<hash>` over HTTPS), so the `SESS` substring matches every
  install without a per-site literal. It over-matches `PHPSESSID` and `JSESSIONID`
  by design — a co-hosted PHP/Java app's session cookie will also trip it, trading a
  little hit rate on those apps for never serving an authenticated Drupal page. As a
  second floor, Drupal sends `Cache-Control: private, must-revalidate` on
  authenticated pages, and `cache_turbo_backend` implies `cache_control honor`, which
  refuses to store that. See [drupal.md](drupal.md).
- **`magento` value-keys `X-Magento-Vary`, exactly like upstream.** Magento's own
  Varnish VCL hashes that cookie's **value** into the cache key
  (`vcl_hash: hash_data(regsub(...))`) and never passes on it in `vcl_recv`. There
  are three distinct things a preset could do with a cookie, and they are not
  interchangeable: **bypass** (skip the cache whenever the cookie is present) is
  what this preset used to do, and it was wrong — the cookie is a segment
  fingerprint set on *any* non-default context (a EUR guest, a switched store
  view), not an auth flag, and a plain anonymous visitor never gets it at all, so
  bypassing sent every non-default anonymous visitor to origin for nothing while
  buying no real safety (the cart is never in the cached HTML — it's fetched
  client-side). **Presence-keying** (one cache bucket for "cookie present", no
  matter the value) would be a genuine leak — it collapses customer A, customer B,
  and a EUR guest into one shared entry. **Value-keying** (this preset's `key_cookies`
  tier) folds the cookie's actual value into the cache key, giving every vary
  context its own entry — safe, and what both of Magento's own cache
  implementations (Varnish VCL and the built-in PHP FPC) already do. The module
  parses the raw `Cookie:` header itself for this, which is also why
  `$cookie_X_Magento_Vary` (nginx does not translate `-` to `_` for cookie names)
  is no longer something you need to work around. See [magento.md](magento.md).
- **`shopware6` value-keys `sw-cache-hash`, the same engine as `magento`.**
  `CacheHeadersService::buildCacheHash()` folds `{rule_ids, version_id,
  currency_id, tax_state, logged_in_state}` into the cookie's value, and
  Shopware's own Varnish config hashes that same value into the cache key
  (`hash_data("+context=" + cookie.get("sw-cache-hash"))`). Bypassing on
  presence would send cart-holding guests and non-default-currency guests to
  origin for nothing — `isCacheHashRequired()` returns true for them too, and
  their data is never in the cached HTML. `sw-states`/`sw-currency` are slated
  for **removal in 6.8** in favour of this one cookie; Shopware now plans 6.8
  for 2027, so this remains forthcoming behaviour. A preset keyed on the old
  cookies would silently stop firing after that upgrade. See
  [shopware6.md](shopware6.md).
- **`ghost`'s query args are load-bearing.** `authMemberByUuid()` authenticates a
  member purely from `?uuid=&key=` with **no cookie at all**, so a cookie-only rule
  set is not safe — a member's page would be stored under a URL anyone can request.
  See [ghost.md](ghost.md).
- **`wagtail` and `kirby` are the two *conditional* presets — and the condition
  fails SAFE.** Both ride a cookie that is issued only when a session actually
  exists (Django's `sessionid` via lazy save; Kirby's `kirby_session`), which is
  what makes them shippable at all. But both stop being logged-in signals if the
  app starts writing sessions for guests — a Django anonymous cart, a Kirby
  template calling `csrf()`. When that happens the guest gets **bypassed**: the hit
  rate drops, nothing leaks. **That direction is the whole ballgame** —
  Flarum's equivalent condition fails the *other* way, which is why its shipped
  preset remains explicitly partial. See [wagtail.md](wagtail.md),
  [kirby.md](kirby.md), and [flarum.md](flarum.md).
- **`typo3` is a conditional cookie rule too — but it is the one that fails
  UNSAFE, not safe.** `FrontendUserAuthentication` sets `$dontSetCookie = true`
  by default, so an anonymous visitor gets no `fe_typo_user` cookie — good hit
  rate, same shape as `wagtail`/`kirby`. But the cookie **name** is read from
  `$GLOBALS['TYPO3_CONF_VARS']['FE']['cookieName']` and is admin-overridable,
  not a per-install hash. A site that sets it loses the match silently, and
  because this is a *bypass* rule, a lost match means a logged-in page gets
  **cached and served to strangers** — the opposite failure direction from
  `wagtail`/`kirby`. If you rename the cookie you must add your own
  `cache_turbo_bypass` **and** `cache_turbo_no_store` for it — the bypass skips
  only the lookup and still stores the logged-in response. `be_typo_user` (backend session) is matched too,
  independently — it catches an editor previewing the frontend, who carries no
  `fe_typo_user` at all. See [typo3.md](typo3.md).
- **`mediawiki`'s dynamic surface is in the query args, not the path.** It
  bypasses `veaction=` but deliberately **not** a blanket `action=` — `action=raw`,
  `action=history`, `diff=` and `oldid=` are deterministic, shared and hot, and
  bypassing them is a pure hit-rate loss. Its cookie prefix defaults to the
  *database name*, so the preset matches the `UserID=` / `UserName=` suffixes
  instead. See [mediawiki.md](mediawiki.md).

## Two traps these guides keep pointing at

**A front-controller redirect changes `$uri`.** The built-in key uses the Host
plus the raw, unparsed request URI, so leaving `cache_turbo_key` unset preserves
the original clean path and query across a typical `try_files ... /index.php`
internal redirect. The PHP examples spell the equivalent intent explicitly as
`cache_turbo_key $host$request_uri;`. Never build a key from `$uri`: it is
decoded, in the PHP location it is already `/index.php`, and `nginx -t` warns
about it. To strip tracking arguments, take the path from `$request_uri`:

```nginx
map $request_uri $request_path {
    "~^(?<rp>[^?]*)" $rp;
}

# in the cached location
cache_turbo_key $host$request_path$cache_turbo_normalized_args;
```

This key needs a `try_files` that passes the query on, such as
`/index.php?$args`, as the guides here do. With a plain `/index.php` the
arguments are gone after the redirect, and pages that differ only in the query
share one entry.

### Keep private routes outside the cache

Preset URI rules and `cache_turbo_bypass_uri` evaluate the current normalized
URI. A `cache_turbo_backend_prefix` rebases that URI for the preset. The
location selected by an internal redirect has its own cache settings, so
apply the private-route policy in the PHP location that handles the request.

For known private paths, use an `http`-level `map` on `$request_uri` as in the
[WordPress](wordpress.md#vhost-page-cache-only) and
[Shopware](shopware6.md#vhost) examples. Pass the result to both
`cache_turbo_bypass` and `cache_turbo_no_store` in each cache-enabled handler.
The first skips lookup, and the second prevents storage. Include deployed
mounts, route aliases, localized paths and plugins when defining the policy.
Keep the preset's cookie and query checks and honor the origin's private
response policy as well.

`$request_uri` is the original, unnormalized request URI. Each guide's private
path map also bypasses paths with percent escapes, repeated slashes or dot
segments, so nginx's path normalization cannot change that decision. These
requests still reach the application, but neither use nor populate this
cache. Escapes in the query alone do not trigger this path rule. Keep any
additional normalization or route aliases used by your application outside
the cache too.

Location-level `cache_turbo_bypass` and `cache_turbo_no_store` lists replace
their respective inherited lists. Repeat every parent cookie or access
predicate alongside the local route predicate in each handler; adding the
route check alone does not retain those custom parent checks.

If you cannot establish which routes are public, keep the generic handler at
`cache_turbo off;` and enable caching only for verified public routes. Where
routing changes location, carry the public-route decision to the handler that
serves the response. See [XenForo](xenforo.md#public-routes-on-a-php-fpm-vhost).

### Session cookies and login state

XenForo's `xf_session`,
Discourse's `_forum_session`, phpBB's `_sid` and MediaWiki's `<prefix>_session`
are all handed to *anonymous* visitors. Putting one in a bypass list drops most of
your traffic out of the cache — a performance bug wearing the costume of a safety
measure. **Check whether a cookie is set for a logged-out visitor before you
bypass on it.**

**How the cookie tier actually matches.** A preset's cookie literals are searched
as plain substrings of the entire `Cookie` request header — names *and* values,
undelimited — not looked up as cookie names. So a literal has to be distinctive
enough that it cannot turn up as an arbitrary cookie *value*, which a visitor may
control; a too-generic literal costs hit rate (bypass is the safe direction, so it
is never a leak). This is a different tier from the value predicates (cookie
name-suffix plus a value operator) and from `cache_turbo_key_cookie` (exact name).
Across repeated `Cookie` fields the classifier accepts an aggregate **8 KiB** of
value bytes, matching nginx's default per-field large-header ceiling. Anything
larger is treated as private/bypass before a partial scan is consulted. Raising
nginx's header limit can therefore reduce hit rate for oversized requests, but
cannot make one cacheable by overflowing the classifier's work budget.

**A cookie name that isn't stable across installs needs a stable fragment or a
value predicate.** Joomla's ordinary session name is a whole-site hash, so its
preset can ship only the separate `joomla_remember_me_` guard and requires the
operator to add the actual session cookie. phpBB's prefix varies, but the `_u`
suffix and guest value `1` are stable, so its preset can suffix-match the name
and apply `_u != 1`. Where a stable fragment exists, the preset ships it:
MediaWiki's cookie prefix varies (it's the database name), but every install shares
the `Token=` / `_session=` / `UserID=` suffixes, so the preset matches those;
Drupal's `SESS` prefix is fixed, so the preset matches that.

## Apps we deliberately do *not* ship a preset for

A preset is only worth shipping when a meaningful share of an app's traffic is
**anonymous, shared HTML** — pages that are byte-identical for every logged-out
visitor. That is the whole business case for a page cache. For some applications
it is simply not true, and a preset there would be an **attractive nuisance**: it
implies caching the app is a good idea, and someone arriving from the WordPress
preset would reasonably assume it does the same job. It cannot.

The answer for these is `cache_turbo off;` — which is already the default.

**Nextcloud.** No anonymous shared surface exists. `/` redirects to `/login`;
`/login` is unique per visitor (it embeds a fresh CSRF token and bootstraps
`oc_sessionPassphrase`) and must never be cached; `/s/<token>` public shares are
random per-token URLs whose audience is a handful of people, so their hit ratio is
≈ 0 while caching them risks serving a **revoked, expired, or password-protected**
share. The bulk of a real instance's requests are WebDAV sync clients and
`/ocs/*` polling — authenticated and per-user. Nextcloud correctly marks its app
responses `Cache-Control: no-cache, no-store, must-revalidate`
(`lib/public/AppFramework/Http/Response.php`), so a cache that honours the origin
(which `cache_turbo_backend` implies) would store *nothing* anyway — a preset could
only "work" by overriding that, which is the dangerous direction. Nextcloud's own
reverse-proxy docs endorse caching **static assets only**, which its stock config
already handles with `immutable` far-future headers. If Nextcloud feels slow the
fix is APCu/Redis, opcache, and `php-fpm` pool sizing — not an HTTP page cache.

**Vaultwarden, vimbadmin, Roundcube** and friends. Same shape: the entire
anonymous surface is a login page, so a preset would be a list that says "bypass
everything". Vaultwarden especially — a preset there is an invitation to
misconfigure a password vault.

**Moodle.** The Nextcloud case twice over. It starts a session and sets
`MoodleSession` for *every* visitor including anonymous ones (`lib/setup.php`), so
a bypass on it would bypass **100%** of requests. Independently, `send_headers()`
(`lib/weblib.php`) emits `Cache-Control: private, max-age=0` at *best* and
`no-store, no-cache` otherwise — so a cache that honours the origin stores nothing
anyway. It is also commonly installed in a subdirectory, which breaks position-0
prefix matching. Three independent failures.

**[PrestaShop](prestashop.md).** The cookie name is `PrestaShop-<md5(version + name + domain)>` —
per-install *and* it changes on every minor upgrade — and auth state lives **inside
that cookie's encrypted value**, invisible to a presence matcher. Its cart/account
paths are operator- and language-editable via a database `meta` table (`/panier`,
`/mein-konto`), so no prefix is shippable either. And decisively: **PrestaShop 8
sends no `Cache-Control` on cart or checkout at all**, so the origin backstop that
saves Drupal and MediaWiki does not fire. All three legs are broken — a URI-only
preset here would not degrade gracefully, it would **leak carts**.

**Flarum's remember-me trap.** Flarum gives every guest the same opaque session
cookie used by an ordinary login. Only a login with "remember me" adds the
matchable identity cookie, so matching that cookie misses ordinary members while
matching the session cookie bypasses every guest. The shipped partial preset and
its remaining boundary are documented in [flarum.md](flarum.md).

OpenCart also ships a partial preset. Its exact base-controller rules do not
cover method-qualified OpenCart 4 routes; [opencart.md](opencart.md) documents
the origin-header backstop and the fail-closed opt-in configuration.

> **Joomla has the same server-side identity shape, and its md5 cookie name is a
> red herring.** Joomla's
> session name is `md5(md5($secret . $session_name))` — per-install, so a fixed-name
> matcher genuinely cannot match it. But solving the *naming* problem would not
> solve the *safety* problem: the session is started **eagerly for every anonymous
> visitor** (`JoomlaStorage::get()` auto-calls `start()`; `WebApplication::
> afterSessionStart()` then writes a **guest** `User` into it), and the guest/member
> bit lives in a **database column** (`#__session.guest`), not in the cookie. So
> even a perfect name match would only find you a cookie that guests also have.
> Being able to *match* a cookie is not the same as being able to *tell users
> apart*. That is why [`joomla`](joomla.md) still carries the ‡ warning.

**[Grav](grav.md), [Craft](craft.md), October, Statamic.** All four die on the cookie, in the two ways this
page keeps repeating. *Guest-issued*: Craft's `CraftSessionId` and October's
`october_session` are perfectly stable literals handed to **every** anonymous
visitor (Craft's own issue tracker: *"the cookie is being set for any user visiting
the site, even if they're not logged in"*). *Per-install*: Grav's session cookie is
`grav-site-<hash>`. Statamic manages **both at once** — `<APP_NAME>_session`, which
is per-install *and* set for every guest. Grav is the painful one: flat-file traffic
is the ideal shape for a page cache, and it still cannot be expressed.

**[Spotweb](spotweb.md).** `spotsession=<sid>.<uid>` is set on **every** non-API
request, anonymous ones included, with a fresh session id each time. Every browser
response therefore carries a `Set-Cookie`, the storage floor stores none of them,
and a cookie bypass would be 100% bypass. The API (`apikey` arg) is cookie-free but
everything shares `index.php?page=`. Docs only: [spotweb.md](spotweb.md).

**[NodeBB](nodebb.md).** Its only session cookie, `express.sid` (config-renameable via
`sessionKey`), is issued to every visitor — guest and member alike — with an
opaque, session-store-backed value carrying no guest/member marker (auth state
lives server-side against Redis/Mongo, not in the cookie). NodeBB's own GitHub
issue #5418, filed by a community member asking for exactly a "logged in"
cookie for this exact reverse-proxy-caching use case, confirms none exists and
none has shipped. The Joomla shape: guest/member bit lives server-side, not in
anything the proxy can read.

**FluxBB.** The value trick that would normally separate guest from member
(phpBB-style: leading pipe-delimited `user_id` field == `1` for guest) works in
principle — but the cookie **name** itself (`$cookie_name`, default
`pun_cookie`) is admin/install-configurable free text with no guaranteed fixed
suffix analogous to phpBB's `_u`. This stacks the Joomla naming-instability
trap on top of an otherwise-workable value trick: a preset keyed to the
default literal name would silently stop matching (fail toward full-bypass,
never a leak, but with no way for an operator to know protection lapsed) on
any install where the name was customized.

**miniBB.** Its one cookie, `miniBBforums`, is also issued to guests via the
anonymous-posting-name feature with an empty password subfield — a phpBB-shape
value split exists in principle, but requires parsing a subfield this module's
cookie-value engine cannot express (same class of limitation as SMF/PunBB,
except those two at least clear the presence-only fallback bar; miniBB's admin
path is also query-arg dispatched with no stable URI-prefix surface to lean on
as compensation). Rejected rather than shipped as a false-confidence partial.

**Forem.** The session cookie name is a fully admin/env-configurable literal
(`ApplicationConfig["SESSION_KEY"]`) with no derivable pattern at all — worse
than Joomla's md5 hash, which is at least a fixed *shape*. The one fixed-name
identity cookie, `forem_user_signed_in`, is only set by the cross-subforem SSO
flow, not by an ordinary Devise login — so it misses the common case entirely
(useless as a sole defensive signal, and not a leak risk only because it's
inert for most logins). Devise's `remember_user_token` is real but opt-in
(remember-me checkbox), which is the Flarum trap: an ordinary login with the
box unticked is indistinguishable from a guest by any cookie. Rejected.

**HumHub.** Yii2's `_identity` (autologin) cookie is only issued when
`duration>0` — i.e. only when "remember me" was ticked. A plain login sets
`duration=0`, so Yii issues only the PHP session cookie, which guests also
receive via any session-touching request (CSRF token issuance, guest search).
No documented second signal distinguishes a plain-login member from a guest.
The Flarum trap, in a new skin: bypassing on `_identity` alone leaks every
non-remember-me session; bypassing on the session cookie zeroes the hit rate.

**Mastodon.** `_mastodon_session` (Rails `ActionDispatch::Session::CookieStore`)
is issued to **every** visitor on **every** request, opaque and rotating, no
guest/member marker (confirmed by mastodon/mastodon#10468 and #23843). The
only persistent-login signal, Devise's `remember_user_token`, is opt-in
(remember-me) — the Flarum trap again. Mastodon's own community nginx configs
that do cache guest traffic bypass on **any** cookie presence at all
(`map $http_cookie $skip_cache_cookie { default 1; "" 0; }`) plus `Authorization`
— i.e. they don't solve this with a named-cookie rule either, they just accept
the same near-zero-hit-rate floor this project rejects a preset for shipping.

**Codoforum.** Closed-source core (no public repo; only third-party SSO
bridges are public). Official docs name an unspecified `rememberMe()` cookie
with no documented name, value, or behavior on an ordinary (non-remember-me)
login — the Flarum trap, unverifiable. Compounded by CodeIgniter's default
session cookie being guest-issued with no accessible source to check for a
value predicate. No public source exists to establish either half of a safe
rule, so this is rejected on evidentiary grounds as much as structural ones.

**WoltLab Suite.** Fails on two independent axes at once. The cookie name
carries a per-installation random hex hash (`wsc_<hash>_user_session`), so no
fixed substring/suffix generalizes across installs — the Joomla naming
problem. And even granting a stable name, WoltLab's own WSC 5.4+ migration
docs describe the session cookie as an opaque signed string set identically
for guests and members, with no documented value split (no phpBB-style `_u=1`
analog) — so a value predicate isn't available either, even per-install.
Closed-source PHP prevents independent verification of either claim.

### Issue trackers investigated in July 2026

**Jira Server/Data Center.** Intentionally no preset. Atlassian documents
[`JSESSIONID` as the authenticated cookie](https://developer.atlassian.com/server/jira/platform/cookie-based-authentication/),
but its own [support trace](https://support.atlassian.com/jira/kb/jira-rate-limiting-is-not-working-due-to-cookies-headers-in-the-requests/)
shows both `JSESSIONID` and `atlassian.xsrf.token` being issued while
`x-ausername` is `anonymous`. Presence cannot separate a user from a guest.
More decisively,
Atlassian's [Data Center CDN
guide](https://confluence.atlassian.com/adminjiraserver/use-a-cdn-with-atlassian-data-center-applications-974378840.html)
says only static assets are cached; dynamic pages and issues are not. A Jira
preset would either bypass everything useful or contradict the vendor's cache
contract. Cache `/s/` and other fingerprinted assets with normal static rules,
not this page cache.

**Request Tracker (RT 6).** Intentionally no preset. RT's
[`Web.pm`](https://github.com/bestpractical/rt/blob/stable/lib/RT/Interface/Web.pm)
derives `RT_SID_<rtname>.<port>`, creates a session when none is supplied, and
sends the session cookie from the web autohandler. Anonymous dynamic requests
therefore receive the same opaque session shape as users. The universal
`Set-Cookie` storage floor already refuses their first response; bypassing on
`RT_SID_` then refuses every later request too. The result is a zero-hit preset.

**Redmine and OpenProject.** Both are Rails applications that use session state
on ordinary requests. Redmine's
[`application.rb`](https://github.com/redmine/redmine/blob/master/config/application.rb)
configures `_redmine_session`; OpenProject's
[`session_store.rb`](https://github.com/opf/openproject/blob/dev/config/initializers/session_store.rb)
defaults `_open_project_session` to an active-record session. In both cases the
guest/member distinction is inside server-side session state, not a readable
cookie value. Redmine also accepts the custom `X-Redmine-API-Key` header in
[`ApplicationController`](https://github.com/redmine/redmine/blob/master/app/controllers/application_controller.rb),
which a cookie/URI/query preset cannot inspect across every API route. A
presence preset finds sessions, not users, and an HTML-only route list would
leave a separate authentication channel invisible.

**Flyspray.** Its core starts a `flyspray` PHP session and creates a per-session
CSRF token, while
[`header.php`](https://github.com/Flyspray/flyspray/blob/master/header.php)
emits `Cache-Control: no-store, no-cache, must-revalidate`. Honoring the origin
stores nothing; ignoring it would be knowingly unsafe.

**Roundup.** The
[`CGI client`](https://github.com/roundup-tracker/roundup/blob/master/roundup/cgi/client.py)
defines a tracker-specific `roundup_session_<tracker>` cookie (or secure
spelling) for visitor state, and rendered dynamic pages send `Cache-Control:
no-cache` plus an already-expired `Expires`. The cookie is created lazily, not
for literally every first-time visitor; the origin's dynamic-page cache policy
is the decisive reason a preset adds no value.

**Phorge.** [`PhabricatorController`](https://github.com/phorgeit/phorge/blob/master/src/applications/base/controller/PhabricatorController.php)
creates an anonymous `phsid` session for CSRF before controller execution, and
the base [`AphrontResponse`](https://github.com/phorgeit/phorge/blob/master/src/aphront/response/AphrontResponse.php)
defaults dynamic output to `Cache-Control: no-store`. The first response cannot
be stored and every later request carries guest-issued session state. No useful
preset remains.

**Trac.** `trac_auth` is a clean authenticated-user cookie, but Trac's current
[`Request.send()` path](https://github.com/edgewall/trac/blob/master/trac/web/api.py)
marks rendered dynamic pages `must-revalidate` with an expired `Expires` value.
A preset implies `honor`, so there is no safe cacheable page surface to unlock.
Static assets belong in ordinary nginx static caching.

**GitLab.** Intentionally no preset. Current public issue and repository HTML
responses create an anonymous `_gitlab_session` and send `Cache-Control:
max-age=0, private, must-revalidate`. GitLab's own
[`NoCacheHeaders`](https://gitlab.com/gitlab-org/gitlab/-/blob/master/lib/gitlab/no_cache_headers.rb)
adds `no-store, no-cache` on still more sensitive responses. Honoring those
headers stores no dynamic HTML; bypassing on `_gitlab_session` also rejects the
anonymous return request. Cache fingerprinted assets and intentionally public
raw objects using their own response policy, not with a GitLab page preset.

**Gitea and Forgejo.** Gitea's common dynamic-web
[`Contexter`](https://github.com/go-gitea/gitea/blob/main/services/context/context.go)
sets `max-age=0, private, must-revalidate` before dispatch, while its static
handler has a separate public policy. A preset that implies `honor` therefore
does not unlock dynamic repository or issue pages. Forgejo also makes the
[session cookie configurable and supports reverse-proxy authentication on web
requests](https://forgejo.org/docs/latest/admin/config-cheat-sheet/); a fixed
cookie rule could miss that header-based identity channel. Keep their static
asset caching separate.

**Zammad.** Every response using its application controller is changed to
`Cache-Control: no-store` by
[`SetsHeaders`](https://github.com/zammad/zammad/blob/develop/app/controllers/application_controller/sets_headers.rb).
That deliberately includes the public knowledge-base controller hierarchy. A
preset would either respect the contract and store nothing or override an
explicit vendor safety boundary.

**osTicket.** Its bootstrap selects PHP's
[`nocache` session limiter](https://github.com/osTicket/osTicket/blob/develop/bootstrap.php),
and the application constructor starts `OSTSESSID` plus session-backed CSRF for
the client and knowledge-base surface in
[`class.osticket.php`](https://github.com/osTicket/osTicket/blob/develop/include/class.osticket.php).
The guest/member split is consequently inside an always-started session and the
origin already forbids shared caching.

**GLPI.** GLPI derives the PHP session name from a hash of the installation path,
host and port in
[`SystemConfigurator`](https://github.com/glpi-project/glpi/blob/11.0/bugfixes/src/Glpi/Application/SystemConfigurator.php),
then [`Session::start()`](https://github.com/glpi-project/glpi/blob/11.0/bugfixes/src/Session.php)
starts it and writes request-specific state. No fixed cookie literal is portable,
and bypassing only the remember-me suffix would miss an ordinary authenticated
session. Its explicitly public CSS/locale endpoints belong under normal static
or response-header-aware caching.

Bugzilla and MantisBT passed the same review and are the two tracker presets
that did ship: both have meaningful anonymous issue pages and observable auth
state. See [bugzilla.md](bugzilla.md) and [mantisbt.md](mantisbt.md).

### Other CMS/publishing candidates checked in the same pass

**WriteFreely.** Public home/collection rendering reads flash state and calls
[`saveUserSession()`](https://github.com/writefreely/writefreely/blob/develop/session.go),
which saves the `wfu` cookie even for an anonymous visitor. **Question2Answer**
does have a login-only `qa_session` cookie, but public question/list rendering
embeds form-security codes; its
[`qa_set_form_security_key()`](https://github.com/q2a/question2answer/blob/bugfix/qa-include/app/users.php)
sets or extends a visitor-specific `qa_key` cookie whenever those codes are
rendered. The shared HTML surface is therefore session-bound despite the clean
login signal, and a `qa_key` guard would bypass the pages worth caching.

**Zenphoto.** Authentication/password cookies are classifiable, but the optional
[`GALLERY_SESSION` branch](https://github.com/zenphoto/zenphoto/blob/master/zp-core/definitions-core.php)
starts a configurable PHP session on public gallery traffic. A preset cannot
know whether it is enabled or what `session.name` an installation selected.
Missing that state can be unsafe; matching only the default would claim
protection it does not have. Use installation-specific manual rules if you have
verified public requests remain session-free.

**Pagure.** The application writes `flask.session.permanent = True` in its
global request setup in
[`flask_app.py`](https://pagure.io/pagure/blob/master/f/pagure/flask_app.py),
and public repository/issue templates include session-backed CSRF forms. The
default cookie name `pagure` is observable, but bypassing it would remove the
return visits that a page cache needs; omitting it would ignore guest-specific
signed session state.

**DokuWiki.** The common
[`inc/init.php`](https://github.com/dokuwiki/dokuwiki/blob/master/inc/init.php)
starts the `DokuWiki` PHP session for dynamic requests. Guest breadcrumbs,
messages and authentication state share it, while the separate `DW<hash>` auth
cookie is installation-derived. A session-presence rule fails safe but makes
the first response unstoreable and bypasses every later request, yielding no
useful page-cache hits.

**Serendipity.** Its common
[`serendipity_config.inc.php`](https://github.com/s9y/Serendipity/blob/master/serendipity_config.inc.php)
starts a path-derived `s9y_<hash>` session, and the public
[`index.php`](https://github.com/s9y/Serendipity/blob/master/index.php) emits
`private` or `no-cache` while using that session for autologin. There is neither
a portable cookie literal nor an origin-approved shared HTML surface.

**PluXml and WonderCMS.** PluXml's public
[`index.php`](https://github.com/pluxml/PluXml/blob/master/index.php) calls
`plx_session_start()` before rendering and uses that same session for article
preview; the helper in
[`core/lib/config.php`](https://github.com/pluxml/PluXml/blob/master/core/lib/config.php)
retains PHP's configurable session name. WonderCMS starts PHP's session at the
top of its single public
[`index.php`](https://github.com/robiso/wondercms/blob/main/index.php) and renders
admin state on the same arbitrary page routes. Both reduce to a broad PHP
session bypass with little shared-cache value.

Dotclear and Wiki.js passed this publishing/wiki batch and ship as
[`dotclear`](dotclear.md) and [`wikijs`](wikijs.md). Dotclear keeps ordinary
frontend rendering session-free; Wiki.js sets `saveUninitialized: false` and
uses a fixed `jwt` cookie for authenticated variants.

**The test to apply before asking for a new preset:** *what fraction of this app's
requests are pages a logged-out stranger can see, that look the same for every
logged-out stranger?* If the answer is "basically none", the app does not want a
page cache, and no preset will change that. Note this is **not** about whether the
app is proxied or PHP or Rails — it is only about the anonymous-shared fraction.

**Frameworks fail this test differently: they cannot be *asked* it.** Django,
Laravel, Rails and friends do not have an anonymous-shared fraction — the code
written on top of them does. A framework preset would be guessing about an app we
have never seen, so instead there is [frameworks.md](frameworks.md), which teaches
the derivation rather than shipping a guess.

## The rule the presets encode

Every one of these guides is an application of the same split:

> **Key on the *variant*. Bypass the *identity*.**

A **variant** (theme, language, device) changes how a page renders but the page is
still shared by everyone who picked that variant — so it belongs in
`cache_turbo_key`. An **identity** (who you're logged in as, what's in your
basket) is shared with nobody — so it belongs in `cache_turbo_bypass` **paired
with `cache_turbo_no_store` on the same variable**. Both halves: the bypass skips
the cache *lookup*, and `cache_turbo_no_store` is what stops the response being
*captured*. A bypass on its own still stores that user's page under the shared
key, where the next anonymous visitor can be served it. (`cache_turbo_bypass_uri`
and the `cache_turbo_backend` presets skip storing too; only `cache_turbo_bypass`
needs the partner directive.)

Putting a session cookie in the **key** instead of the bypass is the classic
mistake: it doesn't share anything (one entry per visitor, hit rate ≈ 0) *and* it
still stores authenticated HTML. It looks like caching and is neither safe nor
fast. Each guide has a worked example.

## Universal safety floors

These defaults apply regardless of the preset:

- A response carrying **`Set-Cookie`** skips storage. With
  [`cache_turbo_ignore_set_cookie`](../README.md#directive-synopsis), an otherwise
  cacheable response that sets only the named cookies may be stored with the
  `Set-Cookie` headers stripped. This option requires a location without an
  active backend preset or cookie-value keying.
- A request carrying **`Authorization`** skips lookup by default and always
  skips storage. With
  [`cache_turbo_serve_authorized`](../README.md#cache_turbo_serve_authorized--let-credentialed-requests-read-public-entries),
  it can read a shared entry stored without credentials when the response
  explicitly permits shared reuse.

A preset *widens* the net for application-specific surfaces those floors miss (an
admin URL with no cookie yet, a search query, a cart page). It does not replace
them — and it is **not a security boundary for your own private routes**. A custom
`/members/` area still needs its own `cache_turbo_bypass` **plus**
`cache_turbo_no_store` (or a `cache_turbo_bypass_uri`, which skips storing on its
own — but only where `$uri` still holds the original path; behind a front
controller use the `map $request_uri` pattern above instead).

## See also

- [Main README](../README.md) — every directive, full syntax
- [CMS backends](../README.md#cms-backends-cache_turbo_backend) — the preset table
- [The cache key](../README.md#the-cache-key) — normalization and `$cache_turbo_normalized_args`
- [Redis L2](../README.md#redis-l2-shared-cache) — sharing one cache across a fleet
- [BENCHMARK.md](../BENCHMARK.md) — numbers
