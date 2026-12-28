# cache-turbo: technical readme

## The problem and the answer

When many visitors request the same public page, the origin can end up
generating the same response many times. Cache-turbo keeps a reusable copy
inside nginx. Workers on one node share an in-memory zone (L1). An optional
Redis or memcached backend (L2) can share stored pages across nodes.

The lookup runs after nginx's access checks. A fresh page that the visitor
may receive can be sent straight from the cache. On an eligible cold miss,
one request claims the fetch while others wait and look again. Where the
page's freshness rules allow it, visitors can receive a stale copy during a
refresh or after an origin error. The output filters check whether an origin
response may be stored, and the serve gate checks whether a stored response
may be sent to the current visitor. See [Life of a request](#life-of-a-request).

## What it costs and what it does not do

A zone uses memory for response headers, bodies and bookkeeping. Finite
space means entries can be evicted. L2 adds a network lookup on eligible
misses, and waiting for a fetch can add latency. The benefit is fewer origin
fetches when requests can share a page.

Enable the shared cache on routes whose responses can be shared across
visitors. Keep account, admin and other personalised responses out of it.
Presets provide bypass rules for known application routes and cookies.
Operators still need to account for site-specific routes and session
cookies. nginx and the application enforce access and authorisation.

Origin protection limits concurrent fetches for eligible pages. Requests
that bypass the cache take the normal nginx path. See
[What may be stored and served](#what-may-be-stored-and-served).

## Glossary

| Term | Meaning |
| --- | --- |
| Origin | The application or content handler that generates the response. |
| Zone (L1) | The shared-memory cache used by nginx workers on one node. |
| L2 | An optional Redis or memcached store that can be shared across nodes. |
| Cache key | The lookup identity built from the host and request URI by default. Configuration can change how it is built. |
| Variant | A representation of the same page selected using supported request headers named by the origin's `Vary` header. |
| Place | The nginx configuration context in which a page was made. A cached page must match the applicable place before it is served. |
| Fresh / stale | A page is fresh within its freshness lifetime. Afterward, a stale page may still be served if the applicable refresh or error rules allow it. |
| Cold miss | A lookup without a page the cache can serve for the request. |
| Claim | A time-limited reservation for a fetch or refresh. |
| Breaker | The circuit breaker tracks origin failures and can defer new origin fetches while it is open. |
| Purge / generation | A purge invalidates stored content. A generation distinguishes current variants from those made before invalidation. |
| Preset | Application-specific rules for recognising requests that should bypass the shared cache. |

## Source layout

The module is 29 files in `src/`, about 61,000 lines, a large part of it
comment. A request comes in through `ngx_http_cache_turbo_access.c` and the
answer goes out through `ngx_http_cache_turbo_filters.c`.
`ngx_http_cache_turbo_module.c` joins the two: it builds the key, applies the
storage policy and sends stored pages. All zone memory for pages belongs to
`ngx_http_cache_turbo_shm.c`, and the presets are plain data.

```mermaid
flowchart LR
    conf["conf.c<br/>directives, defaults"] --> access
    presets["presets.c<br/>tables"] --> match["match.c<br/>cookies, arguments, URIs"]
    match --> access["access.c<br/>lookup, waiting"]
    access --> module["module.c<br/>key, policy, serve"]
    filters["filters.c<br/>capture, store"] --> module
    vary["vary.c<br/>variants"] --> access
    vary --> filters
    access --> shm["shm.c<br/>zone"]
    filters --> shm
    access --> l2["redis.c, memcached.c<br/>L2"]
    filters --> l2
    admin["admin.c, purge.c<br/>management"] --> shm
    admin --> l2
```

The diagram leaves out the common prefix `ngx_http_cache_turbo_`. The table
gives the full names.

| File | Owns | Watch out for |
| --- | --- | --- |
| `ngx_http_cache_turbo_module.h` | Public types: entry, zone, location configuration, request context, the table of L2 driver functions | Included almost everywhere. A layout change also needs `ci/tests/unit/layout_expect.h` |
| `ngx_http_cache_turbo_internal.h` | Internal declarations, page format, flag bits, `ngx_http_cache_turbo_entry_refused` | Repeats the preset types of `ngx_http_cache_turbo_presets.c` |
| `ngx_http_cache_turbo_module.c` | Directive table, start-up, key, Cache-Control parsing, storage policy, sending a page, warm subrequests, variables | Holds the only two ways out of the cache |
| `ngx_http_cache_turbo_access.c` | Lookup, waiting and waking, place, what happens after a refusal or `X-Accel-Redirect` | The order of the steps matters |
| `ngx_http_cache_turbo_filters.c` | Header and body filter: capture, lifetime, store, tags, renewal by 304, replacing an error by a stale page, breaker outcomes | Keeps the pointers to the next filters |
| `ngx_http_cache_turbo_vary.c` | Argument normalisation, classes for encoding, device, language and origin header, variant names | Used for the request and for the answer |
| `ngx_http_cache_turbo_match.c` | Cookie index, query parser, URI prefixes, the bypass rules of presets | Parts are cut out for the fuzz targets: keep the `FUZZ-EXTRACT` markers |
| `ngx_http_cache_turbo_presets.c` | Preset tables, no functions | Its types must equal those in `ngx_http_cache_turbo_internal.h` |
| `ngx_http_cache_turbo_conf.c` | Merging of location settings, directive setters, preset names, start-up warnings | Later merge steps read what earlier steps set |
| `ngx_http_cache_turbo_shm.c` | Zone, tree, LRU, eviction, page memory, claims, breaker state, refresh slots | Page memory is allocated and freed only here |
| `ngx_http_cache_turbo_blob.c` | Digest, checking of the page format, digest of a place | Data from L2 is checked here |
| `ngx_http_cache_turbo_swr.c` | Length of the stale window, chance of a refresh | Arithmetic only |
| `ngx_http_cache_turbo_autotune.c` | Recomputes the refresh tuning of a zone | Takes the zone mutex itself |
| `ngx_http_cache_turbo_purge.c` | `PURGE` of a URL, end of a purge by tag | Must build the same key as the lookup |
| `ngx_http_cache_turbo_admin.c` | Statistics, purge and warm endpoint | Contract in [admin-stats-contract.md](admin-stats-contract.md) |
| `ngx_http_cache_turbo_stats_schema.h` | List of statistics fields | Same contract |
| `ngx_http_cache_turbo_negotiate.h` | Choice of output format from `Accept` | No allocation |
| `ngx_http_cache_turbo_redis.c` | Redis protocol, TLS, lock between nodes, tags, scans | Parks requests |
| `ngx_http_cache_turbo_memcached.c` | Get, set and delete | No tags, no lock between nodes, no TLS, no login |
| `ngx_http_cache_turbo_l2_backoff.h` | Pause after a failed L2 connection, per worker | |
| `ngx_http_cache_turbo_fetch.c`, `ngx_http_cache_turbo_fetch.h` | Small HTTP client to nginx's own listener, for warming | |
| `ngx_http_cache_turbo_crawl.c`, `ngx_http_cache_turbo_crawl.h` | Sitemap crawler | Has a small zone of its own |
| `ngx_http_cache_turbo_crawl_stats.h` | Crawler completion snapshot and result names | Shared by the crawler and admin exporter |
| `ngx_http_cache_turbo_sitemap.c`, `ngx_http_cache_turbo_sitemap.h` | Finds the addresses in a sitemap | Reads untrusted bytes; has a fuzz target |
| `ngx_http_cache_turbo_sitemap_gz.c` | Bounded gunzip of a sitemap | Empty when nginx has no usable zlib |
| `ngx_http_cache_turbo_probe.c` | Test probe | Empty without `NGX_TEST_HARNESS` |
| `ngx_http_cache_turbo_testalloc.h` | Failing allocations for tests | Active only in a `TEST_FAULTS` build |

### Why it is split like this

The files come from splitting one large module file, without changing what it
did. Two results of that are still visible:

- The preset types exist twice. The fuzz build cuts the tables out of
  `ngx_http_cache_turbo_presets.c` and compiles them without any project
  header, so the types have to be in that file as well.
  `ci/tests/unit/check_preset_mirrors.py` compares the two copies.
- Most `.c` files hide their symbols with a pragma instead of a compiler flag.
  nginx has no compiler flags per module, and a flag for the whole build would
  also hide symbols of nginx itself in a static build. Hidden symbols let the
  compiler call internal functions directly.

`ngx_http_cache_turbo_probe.c` is always in the source list and is empty in a
normal build. That keeps the list for a test build and for a shipped build
the same.

### Module order

The `config` script sets no `ngx_module_order`. A dynamic filter module is
then added last, and that places it above the compression filters: it copies
the page before gzip, brotli or zstd changes it. An explicit order put the
module below them. The cache then stored a compressed body, and a client that
did not support that coding got it on a hit. If you load several dynamic
filter modules, this one must be the last one added at configure time.

## Life of a request

The lookup runs after nginx's access rules, so a stored page never skips
`allow`, `deny` or a login check. It ends in one of four ways: the page is
sent from the cache, the request waits, the module answers 503 or 504 itself,
or nginx continues to the origin. In the last case the filters copy the answer
on its way to the visitor and store it if the rules allow it.

The diagram follows a typical cacheable GET.

```mermaid
flowchart TD
    A["Request, access rules passed"] --> B{"Can the cache<br/>be used?"}
    B -- no --> O["Ask the origin"]
    B -- yes --> C{"Can the L1 entry serve this request?"}
    C -- "fresh or stale response allowed" --> S["Send the page"]
    C -- "stale; this request refreshes inline" --> O
    C -- "missing or ineligible" --> D{"Serveable page in L2?"}
    D -- yes --> P["Copy it to L1"] --> S
    D -- "no, or no L2" --> I{"only-if-cached?"}
    I -- yes --> J["Return 504"]
    I -- no --> E{"Breaker open?"}
    E -- yes --> F["Old page if there is one,<br/>else 503"]
    E -- no --> G{"Free claim?"}
    G -- yes --> O
    G -- no --> W["Wait and look again"]
    W --> C
    O --> H{"May it be stored?"}
    H -- yes --> K["Store in L1, then L2;<br/>send to the visitor"]
    H -- no --> L["Send to the visitor only"]
```

### Where the module hooks into nginx

`ngx_http_cache_turbo_init` registers the handlers.

| Phase | Handler (`ngx_http_cache_turbo_` + name) | Task |
| --- | --- | --- |
| POST_READ | `crawl_mark_handler` | Recognise requests of the module's own crawler |
| POST_READ | `method_handler` | Mark a real client GET, so that it can be told from the GET nginx makes for an `error_page` |
| PREACCESS | `audit_preaccess_handler` | Prepare the audit line of admin and `PURGE` requests, so that a refused one is logged too |
| PRECONTENT | `precontent_handler` | Answer `PURGE` |
| PRECONTENT | `access_handler` | First lookup, before `try_files` |
| PRECONTENT | `final_handler` | Second lookup, after `try_files`, only for a page made at another place |
| Output filters | `header_filter`, `body_filter` | Copy the answer and store it |

The name `access_handler` is historical: the function runs in PRECONTENT.
nginx runs the handlers of a phase in the reverse order of registration.
`final_handler` has to run after `try_files`, which may still move the
request, and before `mirror`, which must not copy a request that is answered
from the cache. `ngx_http_cache_turbo_init` therefore puts it at that position
by hand.

### The lookup, step by step

`ngx_http_cache_turbo_access_handler` calls these steps in this order. A step
either answers the request or passes it to the next step.

1. **Earlier passes.** After an internal redirect the breaker first gets the
   result of the previous pass, and claims that no longer apply are given
   back. An answer reached through `X-Accel-Redirect` is not looked up and not
   stored. A page shown after a refusal gets a key of its own.
2. **Can the cache be used?** (`ngx_http_cache_turbo_access_prologue`) Only
   GET and HEAD of a main request, without a body, a method-override header
   or, by default, `Authorization`. Then the key is built, and the preset
   rules, bypass rules and the request's Cache-Control are read.
3. **Zone** (`ngx_http_cache_turbo_access_l1`). One hold of the zone mutex
   finds the variant and the page. The page must belong to this place, must be
   allowed for this visitor and must fit the age limits of the request.
   - Fresh: the page gets a reference, the mutex is released, the page is
     sent.
   - Stale: the page is sent. At most one request gets the claim to refresh
     it. With `cache_turbo_background_update on`, the default, that request
     starts a subrequest for the refresh and gets the stale page as well. With
     `off` it fetches the page itself.
   - Too old: the page is kept in hand as a fallback, and the lookup goes on.
4. **Another place** (`ngx_http_cache_turbo_place_decline`,
   `ngx_http_cache_turbo_place_jump`), see below.
5. **L2** (`ngx_http_cache_turbo_access_l2`). The request is parked while it
   waits for Redis or memcached. A good page is copied to L1 and sent.
6. **`only-if-cached`**: the client does not want the origin to be asked, so
   it gets 504.
7. **Breaker** (`ngx_http_cache_turbo_access_breaker_gate`). When it is open:
   an old page, or 503.
8. **Popularity** (`ngx_http_cache_turbo_access_min_uses`). With
   `cache_turbo_min_uses` a page that is not asked for often enough goes to
   the origin and is not stored.
9. **Claim** (`ngx_http_cache_turbo_access_cold`). One request gets the claim
   and goes to the origin, the others wait. With Redis the winner also asks
   for the lock that the nodes share.

A page from the cache is sent by `ngx_http_cache_turbo_serve`. It finishes the
request, so nginx's content handler never runs.

### The answer from the origin

1. `ngx_http_cache_turbo_header_filter` tells the breaker whether the origin
   succeeded or failed.
2. If the origin failed and a usable old page is in hand,
   `ngx_http_cache_turbo_header_filter_try_sie` sends that page instead. This
   happens before the first byte goes out; later it is no longer possible.
3. `ngx_http_cache_turbo_header_filter_capture` decides whether the page may
   be stored. If so, it copies the headers now, before other filters change
   them. If not, it gives the claim back at once.
4. A 304 to the module's own conditional refresh renews the stored page
   (`ngx_http_cache_turbo_header_filter_freshen_304`).
5. `ngx_http_cache_turbo_body_filter_capture` copies the body into the memory
   of the request. It stops when the body gets too large or is in a file.
6. At the end of the body `ngx_http_cache_turbo_body_filter_store_tail`
   writes the page to L1, then the variant marker, and then sends the page and
   its tags to L2. The visitor does not wait for L2.

### Pages of another place

`try_files`, `index` and `error_page` can move a request to a location with
other access rules. A cached page is therefore served only at the place in the
configuration where it was made, and a moved request gets the page after the
access rules of the new location have run.

In the first lookup a page of another place counts as nothing: no statistics,
no claim, no error answer. When `try_files` has done its work,
`ngx_http_cache_turbo_final_handler` looks again with the key of the original
URI. If the page belongs to an `error_page` target that the current location
names, `ngx_http_cache_turbo_place_jump` goes there without asking the origin
for a page that is still fresh.

### Subrequests

A normal subrequest, for example from SSI or `auth_request`, is never looked
up and never stored. The module starts subrequests of its own to refresh or
warm a page. Their answer is stored but not sent
(`ngx_http_cache_turbo_forward_body`).
`ngx_http_cache_turbo_warm_rebuild_headers` decides which request headers they
carry. A refresh keeps the headers that select a variant, and drops cookies,
`If-None-Match` and `If-Modified-Since`. A warm request of the admin endpoint
keeps only `Host` and `User-Agent`: applications invent headers of their own,
so a list of headers to drop would never be complete.

### Requests that wait

A request is parked while it waits for L2, for the lock between nodes, or for
the claim of another request. The worker serves other requests in the
meantime. When a parked request wakes, the whole lookup starts over. The
request context carries the state needed for the next pass.

A waiter looks again after half the time it has already waited, but never
sooner than 5 ms and never later than 50 ms. It asks L2 at most every 100 ms.
When `cache_turbo_lock_timeout` ends, it serves the old page if there is one
and otherwise goes to the origin (`ngx_http_cache_turbo_cold_wait`).
If the key of the page changes during the wait, for example because of a purge,
the time starts again, up to four times `cache_turbo_lock_timeout` in total. A
waiter that reaches that limit while another request is still fetching gets
503 with `Retry-After`.

A visitor can leave while the request is parked, and nginx then frees the
request. That makes this the part of the module where a mistake is easiest to
make. Three rules follow from it:

- A park must register its cleanup before it starts a timer or a network call.
- After `ngx_http_finalize_request` the request must not be used any more.
- Every park must have a row in `ci/park-sites.tsv` and a test in which the
  client leaves.

### Why the lookup is not in the access phase

A handler that sends a page in the access phase ends the request there. The
access and login checks that are still to come would be skipped. PRECONTENT
is the first phase in which all of them have run. The cost is that a hit also
pays for those checks.

## The cache key

The default base key uses the host name and raw request URI with its
arguments. Different spellings of the URI produce different key inputs.
Requests with the same host and URI share the default base key across
schemes and ports. Use separate zones or include the relevant variables in
`cache_turbo_key` when those listeners serve different representations.
The place and serve checks still apply to every cached response. When the
origin's answer has a `Vary` header, the module derives a key for each variant.

### How the key is built

`ngx_http_cache_turbo_build_key` does this for every request:

1. It takes the value of `cache_turbo_key`, or else the host nginx validated
   followed by the raw URI with its arguments. The default has no scheme and
   no port.
2. `ngx_http_cache_turbo_key_escape` escapes the byte 0x1F where it could be
   confused with a separator of the module itself.
3. `ngx_http_cache_turbo_key_refused` adds the location, the URI and the
   arguments of the error page, for a page shown after a refusal. That page
   can then never take the place of the real one.
4. The values of the key cookies are added, first those of the presets, then
   those of `cache_turbo_key_cookie`. If a cookie occurs more than once, all
   its values count.
5. `ngx_http_cache_turbo_digest` turns the text into 32 bytes: SHA-256 when
   nginx is built with SSL, otherwise two MD5 sums. This digest is the name of
   the entry in the zone and, in hexadecimal, in L2.

When the other key parts match, a missing cookie selects the anonymous
variant. Values longer than 256 bytes use one oversize marker in that cookie's
key component. The marker is distinct from a missing cookie and any in-range
value.

### Arguments

`$cache_turbo_normalized_args` holds the arguments without the known tracking
names and sorted by name. It has an effect only if you put it in
`cache_turbo_key`. If more arguments than `cache_turbo_normalize_max_args`
(default 64) remain, the raw text is used. The reason for that limit is cost:
sorting takes time that grows with the square of the count, and it happens
before the lookup, so a hit pays for it too. The README has
[the measurements](../README.md#cache-key-normalization).

### Variants

With `cache_turbo_auto_vary on`, the default, the origin's `Vary` header
decides whether an address has one page or several.

| `Vary` names | Result |
| --- | --- |
| nothing, or a name in `cache_turbo_vary_ignore` | One page |
| `Accept-Encoding` | A page per encoding, but only if the origin sent a compressed body; otherwise one page |
| `User-Agent` | Two pages: mobile and desktop |
| `Accept-Language` | A page per preferred language tag; with `cache_turbo_vary_language primary` per main language |
| `Origin` | A page per value, because browsers use it to decide who may read the answer |
| a header the active preset bypasses on | One page: in every request that reaches the cache this header is absent |
| `*`, `Cookie`, `Authorization` or any other name | Not stored |

Before the first answer the module cannot know that a page has variants. The
first one that is stored therefore also writes a small marker under a key of
its own (`ngx_http_cache_turbo_marker_hash`). The marker says which headers
matter and holds the generation. A later request reads the marker and computes
the key of its variant from the base key, the generation and its own headers
(`ngx_http_cache_turbo_variant_hash`). The entry of the base key stays empty.
A node that does not know the marker yet has a miss, and never sends the wrong
variant.

A `PURGE` raises the generation, and the old variants can no longer be found.
With L2 a known marker is checked there again, for fresh pages at most once
per `cache_turbo_vary_marker_revalidate` seconds (default 2), so that a purge
on one node reaches the others.

A marker fetched from L2 repairs only the node's L1. An ordinary variant
write publishes its marker to Memcached with `gets` followed by `cas` or
`add`, which preserves a newer generation already held in Memcached.

### Why it works this way

- **Raw URI by default.** Only the operator knows which arguments do not
  change the page.
- **Normalisation as a variable.** The key is free text. Cutting it at the
  first `?` afterwards would be a guess about what is in it.
- **Cookies with a length in front.** A visitor chooses the value of a cookie
  and can put any separator in it. A length cannot be imitated that way.
- **All values of a repeated cookie.** If one of them were left out of the
  key, two visitors could differ in it and still share a page.
- **The full language tag.** With only the first part, readers of `pt-BR` and
  `pt-PT` shared a page.
- **Unknown names in `Vary` stop storage.** The module cannot know how such a
  header changes the page, and a wrong page is worse than an extra fetch.

### Rules

- Every key must go through `ngx_http_cache_turbo_digest`, and its result must
  be checked.
- If a key cookie cannot be read, no key may be built. The request fails
  instead of getting another visitor's page.
- `*`, `Cookie` and `Authorization` can never be put in
  `cache_turbo_vary_ignore`; nginx then refuses to start.
- The generation must always be part of a variant key, also when it is 0.
- Lookup, refresh and purge must build the same key for the same page.
- The text of the key is a stored format as well. Changing it empties the
  cache once for everyone who shares an L2.

## What may be stored and served

Storing and serving are two separate gates. If there is doubt at the first
gate, the page is not stored; that costs a fetch and nothing else. The second
gate checks a stored page again for each visitor. The visitor who asks is not
the one for whom the page was made, and data from L2 is not trusted.

When the origin's headers rule out storage, the capture gate leaves that
response uncached. On an eligible miss, a waiter may already be parked
because the claim was taken before those headers arrived. The
[origin protection rules](#protecting-the-origin) govern that wait and
the circuit breaker's decision to contact the origin.

### The store gate

A page is stored only if all of this is true.
`ngx_http_cache_turbo_header_filter_capture` asks the questions, with the help
of `ngx_http_cache_turbo_response_policy`.

| Subject | Condition |
| --- | --- |
| Request | A main GET or a GET issued by the module to warm or refresh a page; no `Authorization` or client `no-store` |
| Rules | Not bypassed by a preset or `cache_turbo_bypass_uri`, not held back by `cache_turbo_min_uses`, no match with `cache_turbo_no_store` |
| Status | 200, or a status with its own `cache_turbo_valid`. Never 206, and a 304 is not a page |
| Cookies | No `Set-Cookie`, see below |
| Cache-Control | No `no-store`, `no-cache`, `private`, `max-age=0` or `s-maxage=0` in `Cache-Control`, `CDN-Cache-Control` or `Surrogate-Control` |
| `Vary` | Every name can be handled, see [The cache key](#the-cache-key) |
| Permission header | If `cache_turbo_require_header` is set, the answer has that header and it says yes |
| Encoding | Body not compressed by the origin, unless `cache_turbo_key_encoded_origin on` |
| Framing | No declared trailers, no double or conflicting length |
| Body | Complete, in memory, and with its headers at most `cache_turbo_max_size` (default 1 MiB) |

`cache_turbo_cache_control ignore` switches off the Cache-Control row and no
other.

With `cache_turbo_store_head on`, an eligible HEAD miss can schedule an
internal GET. That GET must pass the store gate and marks any resulting
entry for HEAD requests only.

`cache_turbo_bypass` skips lookup. The origin response can populate the cache
if it passes the store gate.

A 5xx answer that you allow with `cache_turbo_valid` never replaces a page
that can still be served.

**`Set-Cookie`.** An answer that sets a cookie is normally personal.
`cache_turbo_ignore_set_cookie` makes an exception for cookies you name. It
applies only if every cookie in the answer is on the list, and it does nothing
in a location with a preset or a key cookie
(`ngx_http_cache_turbo_set_cookie_relax_allowed`). The reason: a visitor
without the key cookie has the key of the anonymous page. If the answer that
gives out the cookie were stored under it, the next anonymous visitor would
get a page meant for that group. The cookie itself is never stored.

### How long a page lives

`cache_turbo_cache_control` decides who sets the lifetime.

| Mode | Lifetime | Prohibitions of the origin |
| --- | --- | --- |
| `respect` (default) | From the configuration | Count |
| `honor` (default with a preset) | From the origin if it gives one, else from the configuration | Count |
| `ignore` | From the configuration | Do not count |

In `honor` mode the first of these that is present decides:
`Surrogate-Control`, `CDN-Cache-Control`, `s-maxage`, `max-age`, `Expires`.

Every page has three moments: until when it is fresh, until when it may be
served stale during a refresh, and until when it may replace an error of the
origin. The origin can set the last two with `stale-while-revalidate` and
`stale-if-error`. `cache_turbo_keep_stale` (default 24 hours) applies only if
the origin gave no `stale-if-error`; the origin's wish is not stretched.
`must-revalidate` and `proxy-revalidate` remove both windows
(`ngx_http_cache_turbo_response_windows`).

### What is in a stored page

A page is one block of bytes: a header of 92 bytes with version, flags,
status, times and place, then the response headers, then the body. Its format
is called CTB6. `ngx_http_cache_turbo_blob_validate` accepts a block completely
or not at all; it repairs nothing.

`ngx_http_cache_turbo_header_skip` names the response headers that are left
out: connection and length fields, `Set-Cookie`, `Date`, `Server`, `Age`, the
CDN control fields and the module's own. A header with an invalid name, or a
value with a line break or a zero byte, is dropped
(`ngx_http_cache_turbo_header_admissible`).

### The serve gate

There are only two ways out of the cache: `ngx_http_cache_turbo_serve` for a
normal answer, and `ngx_http_cache_turbo_sie_rewrite` when a stored page
replaces an error. Both ask `ngx_http_cache_turbo_entry_refused`, which holds
the full list of restrictions a page can carry:

| Mark on the page | Who may get it |
| --- | --- |
| Stored for the breaker only (`cache_turbo_bypass_stale_uri`) | Visitors while the breaker is open |
| Not marked as shareable by the origin | Requests without `Authorization` |
| Stored by a GET scheduled after a HEAD miss | HEAD requests |
| Body compressed by the origin | Clients that accept that encoding |

The place must match too, see
[Pages of another place](#pages-of-another-place). A page that this request
may not get counts as absent, so that one request of a crowd fetches it and
not all of them.

By default a request with `Authorization` does not read the cache at all.
`cache_turbo_serve_authorized on` lets it read pages that the origin marked
with `public`, `s-maxage`, `must-revalidate` or `proxy-revalidate`. The answer
to such a request is still never stored.

The client can set limits as well: `max-age`, `min-fresh` and `max-stale` in
the request are compared with the age of the page
(`ngx_http_cache_turbo_req_serve_verdict`).

### Why the headers are checked twice

Whoever can write to L2 decides which bytes come back. The headers are
therefore checked when a page is stored and again when it is sent. A page made
on this node carries the mark "already checked", which saves the second round.
That mark is a permission, so `ngx_http_cache_turbo_blob_clear_vetted` removes
it from everything that comes from L2. The other marks are restrictions and
stay: removing one of them would open the gate.

### What follows from "the place where it was made"

- Two locations that use the same key for different access rules replace each
  other's page.
- After a location is renamed, its pages are fetched once more.
- Nodes that share an L2 need the same first `server_name` for the same site,
  otherwise they do not accept each other's pages.
- A page after a refusal gets its own key only if nginx refuses before the
  cache is asked. The README explains
  [which refusals that covers](../README.md#the-page-shown-after-a-refusal).

## The shared memory zone

The zone is L1. `cache_turbo_zone` sets its size, and nginx workers on the
same node share it. The zone holds pages, the index used to find them and
coordination state such as fetch claims. nginx can reuse the zone across a
configuration reload. `ngx_http_cache_turbo_shm_init_zone` attaches the new
configuration to the existing shared memory when nginx hands it back.

`ngx_http_cache_turbo_shm_lookup` uses a red-black tree and checks the full
key digest before returning a node. The zone mutex protects the index and
the eviction queues. When space is needed, eviction checks the probation
queue before the protected queue, so that a scan of rarely used pages is
less likely to displace frequently used pages.

A node owns a reference to its stored page. A hit takes its own reference
with `ngx_http_cache_turbo_blob_acquire` while the mutex is held, then sends
the page after releasing the mutex. An eviction or purge can unlink the
node immediately. The page bytes stay alive until the last reference is
released. This keeps the mutex out of the response send path.

## Presets

`cache_turbo_backend` selects rules for a named application. The rules
recognise requests by URI, query argument, cookie or request header. A
matching bypass skips both lookup and storage. Some presets also add the
value of a cookie that represents a shared variant, such as currency, to the
cache key. Keep requests tied to an individual identity out of the shared
cache.

Choose the application names explicitly. Names can stack in one setting.
A setting on a child location replaces the inherited set, and `none`
clears it. An active application preset defaults the Cache-Control mode to
`honor` unless the mode is set explicitly in that block. The
[application guides](./README.md#cms--application-presets) describe the
rules and where an installation needs additional rules.

`cache_turbo_preset` selects timing and admission defaults. Its bands are
`micro`, `conservative`, `balanced` (the default) and `aggressive`.
`ngx_http_cache_turbo_merge_presets` resolves the freshness lifetime,
refresh probability setting, claim lifetime, stale multiplier and minimum
uses. Explicit settings for those individual knobs take precedence.

## Life of a cache entry

A page begins its fresh lifetime when an eligible origin response is
stored. A fresh hit can reuse the page subject to the serve gate. After the
fresh lifetime, the page can still be used during an allowed
stale-while-revalidate window. A request that wins the refresh claim can
refresh in the background while visitors receive the old page, or fetch
inline when background updates are off.

```mermaid
stateDiagram-v2
    [*] --> Absent
    Absent --> Fresh: Eligible response stored
    Fresh --> Stale: Fresh lifetime ends
    Stale --> Refreshing: Request claims refresh
    Refreshing --> Fresh: Replacement stored or matching 304 accepted
    Refreshing --> Stale: Refresh fails and old copy remains
    Fresh --> Purged: Purge invalidates copy
    Stale --> Purged: Purge invalidates copy
    Refreshing --> Purged: Purge invalidates copy
    Purged --> Absent: Next lookup of invalidated copy
```

An eligible replacement starts a new lifetime. A matching 304 can renew the
existing body when `ngx_http_cache_turbo_304_renew` accepts its validator and
updated response policy. It renews only the copy it checked. If refresh
fails, the old copy keeps its existing deadlines. A copy past the ordinary
stale window may still serve as a fallback for an eligible origin error
within its stale-if-error window. See [How long a page lives](#how-long-a-page-lives).

Eviction can remove a copy before those deadlines. A purge invalidates the
copy regardless of its age. Any later fill must pass the store gate again.
See [Purge, tags and generations](#purge-tags-and-generations).

## Protecting the origin

On an eligible miss, a worker takes a claim for the cache key and fetches
the page. Other requests can wait for that fill and recheck the cache.
`cache_turbo_lock_ttl` controls the claim lifetime and
`cache_turbo_lock_timeout` bounds how long a request waits. If the wait
runs out, the cold-wait path can serve an eligible stale-if-error copy it
already found. Otherwise the request can proceed to the origin. Requests
that policy excludes from caching follow the normal nginx path.

Ordinary stale serving follows the page's freshness and
stale-while-revalidate rules. Ordinary stale-if-error can substitute a
retained response for an eligible origin failure within its error window.
`cache_turbo_keep_stale` provides that window when the origin supplies
no honored `stale-if-error`. See [How long a page lives](#how-long-a-page-lives).

The circuit breaker tracks origin failures per shared-memory zone.
Locations using the same zone share its state. Give independent origins
separate zones when their breaker decisions should be independent.
When the open breaker handles a cacheable request, it can serve a retained
copy that is eligible for that request even after the ordinary stale and
stale-if-error windows end. If no eligible copy remains, the module
answers directly with `503` and includes `Retry-After` by default. This
response bypasses nginx's `error_page` handling. After the open interval,
one eligible request probes the origin. Success closes the breaker and
failure opens it for another interval.

## Purge, tags and generations

Purge invalidates stored content. Use `PURGE` on a URL with
`cache_turbo_purge` enabled, or use the admin endpoint for a stored key,
a tag or the zone. Restrict access to both purge interfaces. URL purge
uses the cache's key builder so the target matches the corresponding
lookup. The keyed admin operation addresses a specific key. When an L2
delete is required, the keyed purge waits for its result.

Auto-Vary needs to invalidate a page's variants as well as its base
entry. Redis can enumerate and remove variants through its index.
Without that index, advancing the marker generation changes the lookup
identity so old variants stop matching it. Tag purge uses a Redis index
of stored pages that share a tag. Zone purge clears local entries and can
walk the Redis keyspace for the configured prefix. With memcached, zone
purge clears L1 and reports that the L2 operation is unsupported.

Check the reply body as well as its HTTP status. A reply with
`"complete":false` reports an incomplete or unsupported operation, even
when the status is `200`. See the [admin and purge reply contract](admin-stats-contract.md#admin-and-purge-replies).

## The second level: Redis and memcached

Each node looks in its local zone first. If L1 cannot satisfy the lookup
and L2 is configured, the module can read the shared store. It checks the
stored response before serving it and can promote it to L1. Promotion
preserves a newer local copy. L2 can provide a warm copy after a restart
that empties L1.

| Backend | Shared storage and coordination |
| --- | --- |
| Redis | Reads, writes and per-key deletes, plus cross-node fetch claims and indexed purges. Use `rediss://` for TLS on an nginx build with SSL support. |
| memcached | Reads, writes and per-key deletes. Fetch claims stay local to each node. Use a private network for this backend, since the module's memcached client has no authentication or TLS. |

A failed L2 read leaves the normal miss path available. After a
connection failure the worker can temporarily skip operations to that
backend. When Redis cannot coordinate a fetch, the local claim still
provides coordination within its node. Shared storage does not make
the L1 zones on different nodes a single cache. Other nodes can retain
their local entries, with auto-Vary marker revalidation providing the
check for a changed variant generation.

## Admin, statistics and warming

Use `cache_turbo_admin` to bind a restricted nginx location to a named
zone. `GET` and `HEAD` read statistics. Use JSON for inspection or
`format=prometheus` for a scrape. Monitor hits and misses alongside
evictions, L2 errors and breaker state to see whether a change in hit rate
coincides with memory pressure or a backend problem. The
[statistics contract](admin-stats-contract.md) defines the counters,
their scope and the reply formats.

The admin location also accepts purge and warming requests. A warm
request schedules anonymous fetches for local paths so that a later
visitor may find a page in the cache. Use `POST` with `url` for a list of
paths, or `url_file` for a list under the configured `cache_turbo_warm_dir`.
File-based warming requires nginx thread support and a thread pool.
`cache_turbo_warm_max` caps the work scheduled per request. The
`warmed` count reports successful scheduling. The fetched responses
still go through the ordinary storage policy.

The [sitemap warm crawler](../README.md#sitemap-warm-crawler) is an opt-in
way to prepare public pages at startup or reload and on a configured
interval. It issues requests through the configured server's own
listener. Use warming for pages that are useful to later visitors and
would be eligible for shared caching during normal traffic.

## Known limits

- **Response size and shape.** A cache entry needs a complete, in-memory
  response within `cache_turbo_max_size`. Large downloads and responses
  that need to stream are outside this model.
- **Memory and reuse.** The zone has a fixed memory budget. A workload
  with many distinct keys or variants leaves less room for frequently used
  pages. Use the eviction and occupancy statistics to inform
  [zone sizing](../README.md#zone-sizing-under-lru-pressure).
- **Restart and locality.** A full nginx restart starts with an empty L1.
  An available L2 can provide retained pages after restart. Each node
  still has its own zone and eviction decisions.
- **Fallback availability.** Serving a stale page requires a retained
  copy that is eligible for the request. A route with no such copy
  has no cached response to use during an origin failure.

## Building and supported versions

The module is an ordinary nginx third-party module, built dynamic or static.
Redis and memcached need no client library: the module speaks both protocols
itself. CI tests pinned versions of nginx and Angie, listed in
[.github/versions.env](../.github/versions.env). The configure line and the
package source are in the [README](../README.md#building--the-stack).

### The build script and `config`

`config` in the repository root declares the module to the nginx build. It
registers an auxiliary filter and sets no `ngx_module_order`, so the module's
body filter is placed after the compression filters are added and sees the
body before it is compressed. A change to `config` must never add
`ngx_module_order`.

[ci/tools/ci-build.sh](../ci/tools/ci-build.sh) is the build that CI and a
developer share: it takes `nginx` or `angie`, a version and a mode (debug,
sanitizer, coverage, profile, hardened and more), checks the digest of the
download and builds under `.build/`. The runtime suite needs the fault
injection define, which this script sets.

### Versions

| Pin in `versions.env` | Where CI uses it |
| --- | --- |
| nginx mainline, the default | every pull request and CI Deep |
| nginx stable | CI Deep; control build of the probe scenarios |
| legacy nginx | CI Deep: full runtime suite |
| old stable nginx | CI Deep: compile only |
| Angie | CI Deep only |

No pull request job compiles with Angie. CI Deep's `D-compat` job checks the
Angie build on the monthly schedule and when CI Deep is run manually.

The old stable step exists because nginx releases between the two ages have the
header lists of the newer core but not all of its fields and function
arguments. A version guard in `src/` must name the release that added what it
guards, for nginx and for Angie, which reports an nginx version of its own.

No minimum supported version is stated, and nothing is stated about OpenResty.

### Optional dependencies

| Dependency | Without it |
| --- | --- |
| thread pool (`--with-threads`) | admin purge and warm from a `url_file` |
| `http_ssl_module` | no TLS in the warm crawler's fetch |
| zlib with the gunzip module | gzip sitemaps are refused |
| OpenSSL via nginx SSL support | the cache-key digest uses the non-SSL fallback instead of SHA-256 |
| Redis or memcached | no L2; the zone works alone |

The `nginx-module-testkit` checkout is only needed for the probe scenarios. A
normal build compiles no probe code.

### Compiler warnings

The Build&Test job compiles a listed set of sources with gcc and clang with
extra warnings as errors. A second gate keeps the count of stricter warnings in
the parser files from growing. Both lists are written by hand, so a new source
file is not covered until it is added. The hardened build of the Static job
must show full RELRO, a stack canary, a non-executable stack, fortified calls
and no segment that is both writable and executable.

## Tests

Behaviour is proven by a runtime suite that drives a real nginx and by
`Test::Nginx` files for the presets. Unit tests and fuzz targets cover code
that HTTP cannot reach or malformed input. Sanitizers, memcheck and probe
scenarios cover memory, and own linters cover rules that no run can observe.
A new behaviour gets its test in `ci/`.

### Kinds of tests

| Kind | Where | What only it finds |
| --- | --- | --- |
| Unit (C) | `ci/tests/unit/` | zone state that HTTP cannot reach |
| TSan unit | Build&Test | races on the blob reference count |
| Python checks | `ci/tests/` | a broken harness, gate or pin |
| Runtime suite | `ci/tools/test_runtime.py`, `ci/tools/areas/` | end to end |
| Preset files | `ci/t/` | what one preset configuration does |
| ASan and UBSan | A/UBSan workflow, CI Deep | memory and UB errors |
| Valgrind | CI Deep and two Valgrind workflows | uninitialised reads |
| Fuzz | `ci/fuzz/` | malformed bytes against the parsers |
| Probe scenarios | `ci/prober-scenarios/` | allocation and fd growth |
| Static analysis | Static, CodeQL | defects without running code |
| Module linters | `ci/linter/` | invariants in the source text |

The unit tests compile code cut out of the shipped sources by the
`extract_*.sh` scripts, so a renamed or moved function can break a test build.
The runtime suite runs against a test origin, Redis (plain, with password and
with TLS), memcached, fault injection and clients that abort.

### The runtime suite, shards and pins

The suite is one ordered list of calls in `run_all()` in
`ci/tools/test_runtime.py`; the tests live in `ci/tools/areas/`. CI cuts the
list into contiguous shards of roughly equal time, using
`ci/tools/runtime-timings.tsv`. The sanitizer jobs of a pull request run only
the first part of the list, the `pr` roster; Build&Test and CI Deep run all of
it. A receipt per shard must add up to the whole roster, so a shard that did
not run cannot pass.

The number of tests in each roster and a hash of their names are written down
in `ci/tests/test_asan_observation.py`, `ci/tests/test_asan_tier_split.py` and
`ci/tests/test_runtime_caller_outcome.py`. Adding, removing or moving a test
turns the Static job red until these are updated. That is deliberate: a test
cannot disappear from a roster without a line in the diff.

To add a runtime test:

1. Write it in a file under `ci/tools/areas/` and call it from `run_all()`.
2. Update the pinned counts and hashes in the three files above.
3. A test that needs fault injection must stay behind that condition.

### Running tests locally

The nginx version is `NGINX_VERSION` in `.github/versions.env`. The runtime
suite needs `redis-server` and `memcached`.

```console
ci/tools/ci-build.sh nginx <version> debug
python3 ci/tools/run_named.py --nginx-binary <nginx> --module <module.so> \
    --redis-server /usr/bin/redis-server <test_name>
ci/tests/unit/run.sh
ci/linter/run-all.sh
```

The commit hook runs the linters and only the tests that
`ci/tools/precommit-test-map.tsv` names for the staged files. A new source or
test file needs a row there. The hook treats a build older than a source file
or `config` as a failure, and prints a visible skip when there is no build;
`PRECOMMIT_TESTS=require` turns that skip into a failure. Its probe scenarios
use only a plain testkit build and need `redis-server` and `redis-cli`. The
setup is described in [CONTRIBUTING](../CONTRIBUTING.md).

### Rules for tests

- A test must never be dropped to meet a time budget.
- A checker must have a control that shows it can fail
  (`ci/linter/selftest.sh`).
- A change that can send more requests to the origin needs a test that counts
  origin fetches.

## Continuous integration

A pull request starts one workflow, CI. It works out which checks the change
can affect, calls them as reusable workflows and folds their results into one
job named `gate`. Slow checks run on a schedule or by hand and do not gate a
pull request. No workflow runs on push.

```mermaid
flowchart LR
    pr["pull request"] --> changes["changes:<br/>which lanes?"]
    changes --> asan["A/UBSan"]
    changes --> bt["Build&Test"]
    changes --> st["Static (always)"]
    changes --> ql["CodeQL lifetime"]
    changes --> ss["Stats scrapers"]
    asan --> gate
    bt --> gate
    st --> gate
    ql --> gate
    ss --> gate
    month["monthly"] --> deep["CI Deep"]
    month --> codeql["CodeQL"]
    weekly["weekly"] --> tv["Testkit Valgrind"]
    weekly --> bump["Bump versions"]
    bump -- "opens" --> pr
    hand["by hand"] --> vg["Valgrind"]
```

### How lanes are chosen

The `changes` job runs `ci/tools/ci_impact.py` on the files of the merge commit
and sets one flag per kind of check. A change under `src/` or to the workflows
selects everything; documentation selects nothing, and then only Static runs.
A path that the script does not know is an error, so a new directory must be
mapped before it can merge. A change to the CI policy files themselves must run
every lane. A run started by hand selects all of them.

### Workflows and jobs

Jobs marked "gate" are part of a pull request's result. "Gate, if selected"
means the lane may be skipped when the change cannot affect it; the `gate` job
fails if a selected lane did not succeed or if results and flags disagree.

| Workflow and job | When | Proves | Why | Gating |
| --- | --- | --- | --- | --- |
| [ci.yml](../.github/workflows/ci.yml) `changes` | pull request, hand | which lanes the diff affects | run only what matters | gate |
| ci.yml `asan`, `build-test`, `static`, `lifetime`, `stats-scrapers` | called by CI | the called workflows below | one entry point, one run per change | see below |
| ci.yml `gate` | always | every selected lane passed | one stable check name | the result |
| [asan.yml](../.github/workflows/asan.yml) `asan-single`, `asan-multi` | selected by CI or run directly by hand | ASan/UBSan checks in one process and with several workers, plus a multi-worker abort soak | covers single-process and cross-worker failures | CI gate when selected |
| [build-test.yml](../.github/workflows/build-test.yml) `build` | selected by CI or run directly by hand | builds, unit ASan and TSan, strict compile, runtime suite, preset files | the module works as built | CI gate when selected |
| [static.yml](../.github/workflows/static.yml) `static` | every CI run or run directly by hand | linters, analyzers, secrets, unit tests, hardening, fuzz smoke, probes | a finding can come from any file | CI gate |
| [codeql-lifetime.yml](../.github/workflows/codeql-lifetime.yml) `lifetime` | selected | own CodeQL queries find no new use of a released request | that defect happened before | gate, if selected |
| [stats-scrapers.yml](../.github/workflows/stats-scrapers.yml) `stats-scrapers` | selected | pinned monitoring agents read the statistics | formats stay compatible | gate, if selected |
| [ci-deep.yml](../.github/workflows/ci-deep.yml) `D-soak` | monthly, hand | repeated ASan suite, abort soak, long memcheck soak | too slow for a pull request | no |
| ci-deep.yml `D-fuzz-a` | monthly, hand | a part of the fuzz targets, coverage report, single-process ASan | long input search | no |
| ci-deep.yml `D-fuzz-b` | monthly, hand | more fuzzing, hit ratio bench, `clang --analyze`, ASan repeats | long input search | no |
| ci-deep.yml `D-compat` | monthly, hand | mainline, stable, legacy, old stable and Angie, probes, full scanners, more fuzzing | versions no pull request builds | no |
| ci-deep.yml `D-fuzz-d` | monthly, hand | remaining fuzz targets and ASan repeats | long input search | no |
| [codeql.yml](../.github/workflows/codeql.yml) `analyze` | monthly, hand | standard CodeQL security queries | overlaps the pull request scanners | no |
| [valgrind.yml](../.github/workflows/valgrind.yml) `memcheck-lite` | hand | a short memcheck soak of one branch | ASan and the deep soak cover pull requests | no |
| [testkit-valgrind.yml](../.github/workflows/testkit-valgrind.yml) `prober-memcheck` | weekly, hand | probe scenarios under memcheck | many times slower than native | no |
| [bump.yml](../.github/workflows/bump.yml) `bump` | weekly, hand | opens a signed pull request with new version pins | keeps the pins current | no |

In CI Deep every step continues after a failure so that one finding does not
hide the next; each lane ends with a verdict step that fails unless every
listed step succeeded. `ci/tools/test_deep_lanes.py` holds the list of checks.

The bump workflow takes a new digest from the file it downloads; it checks no
upstream signature. The pull request it opens changes the pins, which selects
every lane.

### What stops a skip from looking like a pass

- The `gate` job accepts `skipped` only for a lane whose flag is off.
- A runtime fixture that did not start fails the job.
- The probe scenarios must assert on a prepared tree and must skip on a plain
  one; both directions are checked.
- A missing linter tool is a failure, not a skip.

Each job builds for itself; only the compiler cache and the upstream archives
are cached, and every download is checked against a SHA-256 digest.

### Reading a red run

Open the log of `gate` first: it names each lane whose result differs from the
expected one. Then open the first failing step of that lane.

| Failure | Look at | Reproduce with |
| --- | --- | --- |
| `changes` | the unmapped path | add it to `ci/tools/ci_impact.py` |
| Static, linters | the "Run linters" step | `ci/linter/run-all.sh` |
| Static, Python tests or pins | the failing test | `python3 -m pytest <file>` |
| Static, scanners | `security-reports` artifact | the step's command |
| Unit tests | the step log | `ci/tests/unit/run.sh` |
| Strict compile | the compiler message | the step's loop |
| Runtime suite | group logs, hang artifacts | `ci/tools/run_named.py` |
| ASan or UBSan | first report in the group log | an `asan` build |
| Preset files | `prove` output | `prove -r ci/t/` |
| Fuzz | crash artifact | `ci/fuzz/build.sh`, then the target |
| Probe scenarios | TAP output | `testkit-stage.sh`, `testkit-run.sh` |
| CodeQL lifetime | SARIF artifact | the queries in `ci/codeql/` |

### Why it is built this way

Pull request CI supplies the checks for merging to the default branch. Before
merging, compare the proposed merge tree with the tree tested by CI and
recheck if a base-branch update changed it. Separate pull request triggers
per workflow ran everything twice. The full CodeQL run and the short
memcheck soak moved to separate workflows with overlapping pull request
coverage in the remaining lanes.

### Rules for workflows

- A called workflow must never carry its own `push` or `pull_request` trigger.
- `pull_request_target` must never be used.
- Each job that opens ports must have its own port range and check it first.
- Every workflow must be listed in the README and in this file
  (`ci/linter/lint-docs-drift.sh`).

## Performance

The published figures are micro-benchmarks on one machine over loopback,
mostly one hot key that always hits. They show the distance between the
contenders on that machine, not what a site will reach. They were taken on
older nginx versions than CI pins now. CI has no performance gate.

### Throughput and latency

From [BENCHMARK.md](../BENCHMARK.md), 2026-06-13: nginx 1.31.1 with default
optimisation, i9-14900HX, Debian 13, `wrk` with 50 connections, 10 seconds per
run, one hot key, 100 % hits, one pass.

| Payload | `proxy_cache` req/s | cache-turbo req/s | p50 | p99 |
| --- | --: | --: | --: | --: |
| 200 B | 492.7k | 604.9k | 48 us | 115 us |
| 200 KB | 41.4k | 56.8k | 522 us | 1.46 ms |
| 4 MB | 2.51k | 2.75k | 10.04 ms | see below |

The p50 and p99 columns are cache-turbo's. For 4 MB bodies BENCHMARK.md
withdraws the p99 figure: repeated runs showed no reliable difference from
`proxy_cache`. The Redis L2 figures matched in this workload. An L1 hit
can still contact L2 for [variant marker revalidation](#variants).

### Hit ratio

The Zipf harness (BENCHMARK.md, 2026-08-19, nginx 1.31.3, 8 clients, 2 KB
bodies, 8000 requests) measured 97.5 % hits for 200 keys that fit the zone and
7.0 % for 5000 keys in a 256 KB zone. It shows that the harness tells the two
apart; it compares nothing.

### Where the time goes

[PERF-PROFILE.md](../PERF-PROFILE.md) profiles the hit path: 200-byte bodies,
a profiling build of nginx 1.31.3. On 2026-08-27 one worker served 191,717
requests per second and 16 workers 498,485. At 16 workers the zone lock took
8.00 % of CPU self time, down from 28.85 % in the run of 2026-08-19; the older
shares are history. Most of the remaining top entries are kernel networking
and scheduling.

For code this means: fewer and shorter lock holds matter more than splitting
the lock, and a change to the hit path should be measured with
`ci/tools/perf-profile.sh`.

### What is not measured

Misses and cold fill, eviction, stale serving and waiting under load, TLS,
HTTP/2 and HTTP/3, a real network, mixed traffic with many keys, memcached,
Angie, other hardware and other cache products. Do not state a number for any
of these.

## If you change something

Update this guide in the same pull request when behaviour, architecture,
defaults or CI change. The [contributing rules](../CONTRIBUTING.md#pull-requests)
record that requirement. Check the revised explanation against the
implementation, including the default configuration and the operator-visible
outcome.

| If you change | Read | Preserve | Check |
| --- | --- | --- | --- |
| Request path, key or response policy | [Life of a request](#life-of-a-request) and [What may be stored and served](#what-may-be-stored-and-served) | Access checks and per-request serve eligibility | Relevant unit and runtime cases |
| Preset matching or defaults | [Presets](#presets) and the affected application guide | Bypass of private routes and precedence of explicit settings | Affected preset and configuration tests |
| Freshness, claims, purge or L2 | [Life of a cache entry](#life-of-a-cache-entry), [Protecting the origin](#protecting-the-origin) and [Purge, tags and generations](#purge-tags-and-generations) | Eligibility of fallback copies and the reported scope of invalidation | Relevant runtime cases with the affected cache tiers |
| Admin formats or warming | [Admin, statistics and warming](#admin-statistics-and-warming) and the [statistics contract](admin-stats-contract.md) | Published reply formats and the distinction between scheduled work and stored pages | Admin runtime cases and scraper checks when formats change |
| Workflows or lane selection | [Continuous integration](#continuous-integration) and `ci/tools/ci_impact.py` | Coverage of affected changes and accurate gate results | `ci/tests/test_ci_impact.py` and the docs drift check |

`ci/linter/lint-docs-drift.sh` checks that the guide names every workflow
and source file and flags named paths that have disappeared. Review the
descriptions of changed behaviour alongside that inventory check.
