# Current admin statistics contract

`ci/tests/stats-contract.json` records the ordered JSON keys and Prometheus
families, including HELP and TYPE. The JSON renderer emits a compact object
and newline; legacy Prometheus families emit HELP, TYPE and one zone-labelled
sample per family. The `vhost_registry` fixture section freezes the additional
registry JSON structure and metric HELP, TYPE, label order and fixed values.
The admin location's effective `lock_ttl` occurs only in JSON.
`cost_ms` maps to `cache_turbo_regen_cost_ms`; `breaker_state` is a string in
JSON and 0, 1, or 2 in Prometheus. `alloc_failures` maps to
`cache_turbo_zone_alloc_failures_total`. Other Prometheus names use the JSON
key with the `cache_turbo_` prefix and, for counters, `_total` suffix. This
describes the current output, including the historical TYPE choices.

A scrape reads counters separately, not as a globally atomic snapshot. The
capacity scalars `used_bytes`, `zone_reserved_bytes`, `zone_size_bytes`,
`entries` and the `alloc_failures` counter are sampled together under the slab
mutex in O(1) time, then rendered after unlock. `zone_size_bytes` is the full
configured mapping; reserved bytes are that size minus wholly free slab pages.
Reserved bytes include allocator metadata, fixed zone allocations and bin
slack, while the existing used gauge keeps its payload/metadata charge
semantics. `entries` counts resident L1 nodes, including cached entries, miss
counters/single-flight stubs and Vary markers. It changes only when a new node
is linked or a resident node is finally removed; body allocations,
replacements and temporary LRU moves do not add entries. Failed allocations
add no entries; eviction on the allocation path can reduce occupancy. Reloads
retain the shared tally. Empty, full and reloaded zones satisfy `used_bytes <=
zone_reserved_bytes <= zone_size_bytes`. GET and HEAD, including the legacy
`autotune=1` query, do not force autotuning. A scrape reads the breaker's
stored state; it does not advance an expired OPEN breaker.

`alloc_failures` counts payload/metadata allocation funnels that return NULL
once eviction retries are exhausted. A failed slab attempt followed by a
successful retry adds zero; one terminal failure adds exactly one regardless of
the number of retries. A request can encounter several independent funnels,
including fail-open stub/counter/memo allocation, so this is not a failed-request
count. Fixed zone-init allocations are excluded. Failed allocation creates no
resident node, but legitimate retry eviction can reduce `entries`. S24 emulates
a terminal failure through the same accounting path, without slab calls or
eviction. GET/HEAD scrapes only copy the counter under the existing capacity
mutex hold. A fresh mapping/full restart starts at zero; reload retains it.
It is a plain mutex-protected `ngx_uint_t` with unsigned native-width wrap to
zero at its maximum, without saturation; the module's existing platform-width
restrictions still apply.

The zone directive accepts a nonempty nginx configuration token. The nginx
configuration parser determines which bytes can be represented. Quoted tokens
can represent a quote, a backslash, and a newline. The schema renderer now
escapes these as `\"`, `\\` and `\n` in Prometheus label values. This intentionally
repairs the historical literal insertion of these bytes, which could produce
invalid exposition. Labels needing no escaping retain their exact historical
bytes. JSON keys and string values use JSON escaping, including control bytes;
the zone name is not a JSON field. The focused test covers these label cases,
punctuation and an ordinary name, plus empty-name rejection.

A private typed descriptor table supplies names, historical HELP/TYPE, source
member offsets and per-format order. One bounded snapshot contains the backend
stats, the admin location's effective `lock_ttl` and registry samples.
The renderer first measures descriptor prose, escaped labels and full atomic or
signed time widths, then allocates once and bounds every append. Overflow or a
short buffer fails closed without sending partial JSON or exposition. This
admin-only work introduces no cache request-path allocation or lock. The
capacity sample adds one bounded admin-only mutex hold.

The table maps each field to every production writer function and its relevant
conditional classes. Function names omit the common `ngx_http_cache_turbo_`
prefix; `access`, `filters`, `shm`, `module`, `autotune`, and `conf` refer to
the corresponding `src/ngx_http_cache_turbo_*.c` files. All shared fields are
also initialized by `shm:shm_init_zone`. Reads in renderers, probes and purge
completeness calculations are not writers.

<!-- markdownlint-disable MD013 -- source mapping table -->

| JSON field(s) | Writers and conditions beyond initialization |
| --- | --- |
| hits | `access:access_l1_serve_fresh`, `access_l2_promote_serve` (fresh promotion), `access_cold` (fresh entry found on either cold-resolution path) |
| misses | `access:veto_request`, `access_prologue` (bypass or expired/policy paths), `access_breaker_gate`, `access_min_uses`, `cold_resume_locked`, `access_cold`, `access_handler`, `cold_wait` (timeout/resume/fallback paths) |
| stale_serves | `access:access_l1_serve_stale`, `access_l2_promote_serve` (stale promotion), `access_only_if_cached`, `access_breaker_gate`, `cold_wait` (stale and error fallback delivery paths) |
| refreshes | `access:access_l1_serve_stale` (refresh initiation), `filters:header_filter_freshen_304` |
| evictions | `shm:shm_evict_one` (both LRU victim branches) |
| l2_hits, l2_misses | `access:access_l2_promote_serve`, `access_l2_miss_account`, respectively |
| lock_waits | `access:cold_wait` (entering wait) |
| min_uses_skips | `access:access_min_uses`, `access_cold` (below-threshold paths) |
| l2_neg_skips | `access:access_l2_marker_get`, `access_l2_neg_memo` |
| bypasses | `access:veto_request`, `access_prologue` (bypass branches) |
| refuse_set_cookie, refuse_encoded, refuse_cache_control, refuse_require_header | `filters:capture_count_refusal` (corresponding reason branches) |
| refuse_vary_unsafe | `filters:header_filter_capture` (unsafe Vary branch) |
| refuse_authorization | `access:access_eligible`, `filters:capture_count_refusal` |
| refuse_partial, refuse_head | `filters:capture_count_head_partial` (corresponding request/response branch) |
| cost_ms | Derived in `shm:shm_stats` from `cost_sum_ms` and `cost_count`, both advanced by `autotune:autotune_record_cost` |
| autotuned_beta, autotuned_load | `autotune:autotune_recompute_locked` publishes both only for a nonnegative verdict |
| breaker_state | `shm:shm_breaker_state` (OPEN promotion and lease reclaim), `shm_breaker_record` (failure/open, probe success/close and failure/reopen transitions), `shm_breaker_release` (probe without an outcome, back to open) |
| breaker_opens | `shm:shm_breaker_record` (successful CLOSED-to-OPEN transition) |
| sie_serves | `filters:header_filter_try_sie`, `body_filter_midbody_rescue`, `access:cold_wait` |
| breaker_serves | `access:access_only_if_cached`, `access_breaker_gate` |
| origin_failures | `filters:breaker_settle` (response failure and retry-failure replay) |
| varidx_drops | `filters:body_filter_varidx_store` (pre-transport index write failure) |
| tag_index_drops, tag_cap_drops | `filters:body_filter_tag_index` (index write failure and tag cap truncation, respectively) |
| bg_inflight | `module:warm_one` (bounded reservation and error unwind), `bginflight_cleanup` (subrequest pool cleanup) |
| sketch_gen, sketch_bumps, admission_refused | `shm:sketch_halve`, `shm_sketch_bump`, `shm_admit`, respectively |
| used_bytes | `shm:shm_alloc_evict` (successful allocation), `shm_free_locked` (free or underflow clamp) |
| alloc_failures | `shm:shm_alloc_evict` (terminal NULL after retries, including S24) |
| stores | `filters:body_filter_store_tail` (once per stored object, guarded by the per-request `store_counted` latch) |
| refresh_successes, refresh_failures | `module:warm_one` outcome cleanup, exactly one of the two per background refresh subrequest; success is set by `filters:body_filter_store_tail` and `header_filter_freshen_304` |
| l2_lookup_errors, l2_backoff_skips | `access:access_l2_failed` (a completed GET that failed, right after the prologue, before any return of the pass) and `access:access_l2_declined` (launch failures) for lookup errors, once per request; `access:access_l2_declined` for GET skips, once per request; SET skips are counted by the L2 op accounting |
| l2_store_errors | `redis`/`memcached` `l2_account` for a SET op (`is_store`), once per op |
| metadata_nodes, key_nodes_created | `shm:lru_insert_new` (the one funnel for a brand-new node: `key_nodes_created` once per new node, `metadata_nodes` once per new COUNTER-kind node); `shm:shm_entry_removed` (`metadata_nodes` down once per final removal of a COUNTER node) and `shm:shm_store_locked` (`metadata_nodes` down when a resident COUNTER node becomes an ENTRY) |
| markers | `shm:shm_store_marker` (new marker), `shm_evict_one` (both LRU branches), `shm_drop_locked` |
| lock_ttl | `conf:lock_ttl_conf` parses and clamps; `conf:merge_presets` sets the effective admin-location configuration |

<!-- markdownlint-enable MD013 -->

`l2_misses` records that L2 did not satisfy an L1 miss on that lookup. A later
lookup can still serve the request, so the counter does not say whether the
request reached origin. Accounting precedes the post-lookup only-if-cached
504 or circuit-breaker rejection. Requests rejected before cache lookup do
not reach this accounting.

`shm:shm_init_zone` reuses the old shared zone on reload, retaining all of the
shared values above, including an OPEN breaker, while a fresh zone is initialized
anew. A full stop and start creates fresh shared memory: the fields initialize to
zero, except `breaker_state` starts CLOSED. `lock_ttl` is location configuration
and is re-parsed and merged on reload or restart, not inherited as a shared
counter. The focused runtime test checks hits and misses over reload and full
restart; the other fields' lifecycle here is traced from the initialization and
reuse paths, not individually exercised across a reload.

Store and refresh outcome counters:

- `stores` counts cache objects written to L1 by the origin-to-cache store
  tail, once per stored object. It excludes Vary markers and variant indexes,
  stores refused by `store_if`, failed stores, stores rolled back after an
  auto-Vary marker or index failure, and the L2-to-L1 fill.
- `refresh_successes` and `refresh_failures` count background refresh warm
  subrequests, exactly one of the two per subrequest (decision A6). A refresh
  succeeds when it stored the entry or freshened it by a 304. A 5xx answer is
  a failure even when negative caching stored it (it still counts in
  `stores`); every other end is a failure too, so a subrequest whose context
  was lost to an internal redirect counts as a failure. The sum is therefore
  not required to equal `refreshes`.
- Every other warm subrequest counts the same way, including the GET fill
  that `cache_turbo_store_head` starts for a cold HEAD miss (which does not
  move `refreshes`).
- The admin warm endpoint is excluded (decision A7): neither counter moves for
  it. The outcome is recorded once per warm subrequest, at request-pool free, so
  it moves when the triggering request is released, not when the warm
  subrequest ends. It does not depend on `background_update_max`.

L2 outcome counters (zone level, object GET and SET only):

- `l2_lookup_errors` counts a request once when any L2 GET it attempted
  failed (connect, timeout, protocol or other error) or could not be
  launched for a reason other than the connect backoff window (a connect
  error reported at once, a preamble failure, or a local allocation failure
  before the launch). Any GET means the object GET or the Vary marker GET,
  on the initial lookup or on a cold-wait re-poll. It counts whatever serves
  the response: an origin fetch (including a no-cache request that issued
  its GET under an open breaker and goes to the origin because the breaker
  left OPEN while the GET was in flight), an L1 serve (after a concurrent
  fill of the same key, or after a failed warm marker revalidation), an
  only-if-cached 504 or an open-breaker 503. A marker GET
  that completes as a miss followed by a failed object GET counts once, and
  so does a request whose initial GET missed and whose cold-wait re-poll
  failed. A GET skipped by the connect backoff window is not a lookup error.
- `l2_backoff_skips` counts L2 object or Vary marker GET or SET attempts
  skipped while the connect backoff window was open: a GET once per request,
  a SET once per op.
  A skipped attempt never counts as a lookup error, but a later attempt of
  the same request that fails can, so one request can move both counters.
- `l2_store_errors` counts L2 object and Vary marker SET ops that failed
  after the write-through was issued, once per op, whatever the failure
  reason other than backoff.
- The Vary marker GET counts as the request's L2 lookup, as the marker SET
  counts as an L2 SET. A failed marker GET counts once in
  `l2_lookup_errors` (the request does not then try the object GET), whether
  the request falls through to origin or is served from L1, and a marker
  GET skipped by the connect backoff
  window counts in `l2_backoff_skips`, under the same once-per-request
  latches as the object GET: a request whose marker GET and object GET are
  both skipped counts one backoff skip.
- A GET whose launch fails synchronously for a non-backoff reason counts in
  `l2_lookup_errors` (once per request, under the same latch) and in its
  vhost `backend_errors` slot; it does not move `l2_misses`. A local
  allocation failure before the launch reaches no backend, so it counts in
  `l2_lookup_errors` only.
- These once-per-request latches live in the module's request context, which
  an internal redirect (`error_page`, `X-Accel-Redirect`, a rewrite into a new
  location) clears, as it does for every other per-request latch here. A
  redirected request that reaches another cache-enabled location starts a
  fresh lookup there, so a failed or backoff-skipped GET on that pass counts
  again; each count still matches an L2 GET that was attempted or skipped.
  After `X-Accel-Redirect` there is no new lookup: that pass counts one bypass.
- Admin purge, lock, tag and DEL operations never move these zone counters;
  the vhost `backend_errors` slots still count every slot-bearing op.

The lifetime counters (`hits`, `misses`, `stale_serves`, `refreshes`,
`evictions`, `l2_hits`, `l2_misses`, `lock_waits`, `min_uses_skips`,
`l2_neg_skips`, `bypasses`, `stores`, `refresh_successes`,
`refresh_failures`, `l2_lookup_errors`, `l2_store_errors`,
`l2_backoff_skips`, all `refuse_*`, `breaker_opens`, `sie_serves`,
`breaker_serves`, `origin_failures`, `varidx_drops`, `tag_index_drops`, and
`tag_cap_drops`) are `ngx_atomic_t` and increment with unsigned machine-word
arithmetic. They wrap modulo the atomic width, with no saturating or reset
operation on overflow. Nginx's `ngx_atomic_t` is a volatile unsigned atomic word;
its precise width follows the nginx platform. The module rejects a 32-bit
pointer layout and asserts sufficient atomic width for its breaker word
(`module.h` packed-probe layout guard), so do not infer support for a 32-bit
build. `sketch_gen`, `sketch_bumps`, `admission_refused`, and `alloc_failures`
are mutex-protected `ngx_uint_t` counters and wrap modulo that unsigned native
width; sketch aging
resets the cursor, not `sketch_gen` or the lifetime `sketch_bumps` value.

`metadata_nodes` is a live gauge of resident L1 key-metadata nodes that hold
no stored body: the resident COUNTER node kind, which holds min_uses
counters, cold-miss lock stubs and L2 negative memos. A min_uses key stays
COUNTER-kind until a store succeeds, so it includes keys that passed the
threshold whose store was refused (for example the response policy refused
capture, as for `Set-Cookie`) or failed; it is not a count of below-threshold
keys. Vary markers are in `markers`, not here. It is a subset of `entries`
and is sampled with it under the same mutex hold, so one sample satisfies
`metadata_nodes <= entries`. It is not a count of stores. With no L2 negative
memos and no in-flight cold-miss lock stub it is the count of min_uses counter
nodes; otherwise it is larger, and a min_uses-only split is not exported.
`key_nodes_created` is a lifetime counter of brand-new L1 key nodes linked,
whether or not a body is ever stored; in-place reuse of a resident node and
removals do not move it. Both are zero-initialised on a fresh zone and retain
their value across reload with the rest of the shared tally.

`markers` is an atomic live gauge: insertion adds and actual removal subtracts;
its arithmetic is modular if bookkeeping overflows or underflows. `bg_inflight`
is an atomic live gauge incremented only when a nonzero cap is configured;
zero cap means unlimited and does not track inflight work. Reservation and
cleanup use unsigned atomic addition/subtraction, with an upper-cap check on
reservation and no saturation on subtraction. `used_bytes` is a mutex-protected
`ngx_uint_t` gauge: successful allocation adds with native unsigned arithmetic;
free subtracts if sufficient, otherwise logs an alert and clamps to zero. These
gauges can decrease and are not lifetime counters.

`cost_ms` is an unsigned integer quotient of independently read atomic
`cost_sum_ms` and `cost_count`; zero count produces zero. Both accumulators wrap
modulo atomic width, so a wrapped count can trigger that zero sentinel and the
quotient is not a monotonic counter. `autotuned_beta` and `autotuned_load` are
atomic stored verdicts rather than accumulators: recomputation takes unsigned
window differences, keeps the previous values for a negative/insufficient-data
verdict, and otherwise publishes the calculated values with beta/load clamps.
Zero beta means use the preset; zero or 1000 load means baseline. Intermediate
unsigned window arithmetic follows native width and can wrap before the final
clamp. Neither value is promised monotonic.

`breaker_state` is a string derived from the low state bits of a packed atomic
word (Prometheus emits the corresponding 0/1/2). The generation bits wrap under
their masks and promotion skips the zero lease sentinel; the packed probe's
generation and relative timestamp each use their documented masked widths.
The displayed state is a state-machine result, not an increasing counter.
`lock_ttl` is a signed `time_t` rendered only in JSON; explicit zero is rejected
and oversized configuration is clamped to `NGX_HTTP_CACHE_TURBO_TTL_MAX`, so
it has configuration/clamp semantics rather than counter wrap semantics. None
of these individually read fields form a globally atomic snapshot, and the
unlocked diagnostics do not establish a concurrency-consistent capacity
inequality.

## Configured vhost identities

`cache_turbo_zone name=NAME SIZE [admission=on|off] [vhosts=N]` accepts
`vhosts=0..1024`, default 64. Options may appear in either order; duplicate
options are errors. Zero disables vhost registration and automatic-name length
validation. `NAME` must be well-formed UTF-8. Without `vhosts=`, a fresh
mapping whose slab cannot hold the default registry drops the identities that
do not fit and the cache still starts. At startup and reload the default
registry itself does not consume the last two wholly free slab pages. It
can still use space on already assigned pages. Later zone allocations,
including the W-TinyLFU frequency sketch, can use those pages. This leaves
headroom at registration, not guaranteed capacity for a response. An
explicit `vhosts=N`, including `vhosts=64`, does not apply the reserve and
fails startup if the registry does not fit.

The per-backend reachability writer and fixed record queue increase the size
of each vhost slot.
For tightly sized zones with explicit `vhosts=N`, run `nginx -t` with the new
module and production configuration before deployment. Increase the zone
`SIZE` and recheck if the registry no longer fits.

A changed `vhosts=` value takes effect only with a new shared mapping. When
nginx reuses the mapping on reload (same zone name and `SIZE`), the reload is
rejected with "vhosts capacity change requires restart" and the old
configuration keeps running; restart instead. When the reload also changes
`SIZE`, nginx creates a new mapping: the new capacity applies, and that
zone's counters and retained registry slots start from zero, as on restart.

The server-only `cache_turbo_vhost IDENTITY;` overrides the effective core
server name. It accepts one static literal of 1..255 bytes, with no dollar
byte; duplicate directives are errors even when registration is disabled.
Otherwise enabled cache bindings use nginx's derived `server_name` bytes,
including core lowercasing, stripped leading dot, regex tilde and pattern,
or the empty default name. The automatic identity is limited to 255 bytes
only for eligible bindings with registration enabled. Admin-only and cache-off
locations do not register identities. Names are never taken from request
Host, SNI, URI, captures or variables. The effective identity must be
well-formed UTF-8 (no overlong forms, surrogates or code points above
U+10FFFF); otherwise configuration fails. Valid bytes are kept byte for byte.
Equal bytes in the same zone share one pending configuration binding; zones
remain independent.

## Registry export

JSON appends `vhost_registry_drops` (unsigned counter) and `vhosts` (array)
after the legacy scalars. Each retained slot has `vhost` (canonical identity),
`requests` (`hit`, `miss`), `backend_errors` and `key_nodes_created`. The fixed
backend objects are `origin` (`transport`, `http_5xx`), `redis` and `memcached`
(each `connect`, `timeout`, `protocol`, `auth_tls`, `backoff`, `other`). Every
counter is emitted, including zero; a counter is zero until its failure occurs.

`key_nodes_created` is a lifetime counter of the brand-new L1 key nodes that
requests bound to this vhost created. It moves at the same `shm:lru_insert_new`
funnel as the zone `key_nodes_created`, by exactly one per new node: a min_uses
counter, a cold-miss lock stub, an L2 negative memo, a Vary marker or a stored
entry. In-place reuse (a repeat miss, the promotion of a counter or stub to an
entry, a refresh) does not move it. A creation with no vhost slot (no binding
or a registry-refused identity) moves only the zone counter, so the sum over
vhosts is at most the zone `key_nodes_created`. The bound holds within every
scrape, also while creations are in flight: a creation moves the zone counter
before the vhost slot, and a scrape reads the vhost slots before the zone
counter, so every slot creation it sees is already in its zone value. On 32-bit
builds the counters are 32 bits wide and wrap, and once a counter wraps
the bound no longer holds; 64-bit counters do not wrap in practice. Label
the catch-all `default_server` with its own `cache_turbo_vhost` identity to
see unknown-Host key churn per vhost.

The request path increments these counters at the terminal site of the
failing operation, in the slot of the vhost that issued it:

- `origin.transport` counts an upstream transport failure and
  `origin.http_5xx` a returned status 500 to 599, each once per request and
  before `stale-if-error` can rewrite the response. A cache hit, a
  module-generated response and an `error_page` internal redirect do not
  count.
- `redis` and `memcached` count every operation of that backend that
  carries a vhost slot, exactly once per failed operation. One cache miss
  can issue several (the lookup GETs and the write-through SET), so one
  request can add more than one. The zone `l2_*` counters count object GET
  and SET only; the Vary marker GET and SET count as the request's object
  GET and SET.
- The first classification of an operation wins. A refused or failed
  connect is `connect`; any deadline (including one that expires while the
  connect or the TLS handshake is still pending) is `timeout`; a reply that
  cannot be framed or parsed is `protocol`; an operation skipped inside the
  `connect_backoff` window is `backoff`.
- A framed Redis error reply (exactly one complete `-ERR ...` line, with
  no bytes after it) is `other`; it is classified only once complete, so a
  `-ERR` split across reads counts `other`, not `protocol`. A memcached reply that is not the expected
  answer is `other` when it is exactly one complete line that is an error
  line (`ERROR`, `CLIENT_ERROR ...`, `SERVER_ERROR ...`) or a failure status
  (`NOT_STORED`, `EXISTS`, `NOT_FOUND`), the same rule for a GET and for a
  SET or DELETE. A SET acknowledgement is only the exact line `STORED`; a
  DELETE acknowledgement is only the exact line `DELETED` or `NOT_FOUND`.
  The acknowledgement of the other op (a SET answered `DELETED` or
  `NOT_FOUND`, a DELETE answered `STORED`) is a complete status line, so
  it is `other` and the connection is not pooled; a longer word such as
  `STOREDX` is an unexpected line. Any other unexpected line, a bare LF
  inside a Redis or memcached error line, and any of these lines followed
  by more bytes, is `protocol`. This holds in the Redis connection preamble (a framed
  `AUTH` or `SELECT` error stays `auth_tls`; a bare LF is `protocol`) and
  in the write and lock drains, whose connection is then not pooled. A
  preamble success reply must be one CRLF-framed `+` line: a success line
  ending in a bare LF or holding a stray CR, and any reply type other than
  `+` or `-`, is `protocol` and the real command is not sent. The real
  command is sent only after the last preamble reply, so a byte read
  together with that reply answers nothing yet sent: it is `protocol` and
  the command is not sent. A preamble reply line holding a CR not followed
  by LF is `protocol` at once, before its LF arrives, not a `timeout`, and
  so is a preamble reply line whose first byte is neither `+` nor `-`. In the
  Redis write and lock drains, any reply line that ends in a bare LF,
  holds a bare LF before its CRLF, or holds a CR not followed by LF is
  `protocol` at once, not a `timeout`, and the connection is not pooled.
  The same holds for the length line of a Redis GET reply and for every
  line of a SCAN or SSCAN page (admin purge walks have no vhost, so the
  latter fail the purge without a per-vhost count). A
  memcached GET answered `END\r\n` followed by more bytes is `protocol`,
  and a bare LF on the GET first line is `protocol` at once, without
  waiting for more bytes. A local failure, such as an allocation
  failure while reading a valid reply, is `other`. An error reply to a
  Redis `AUTH` and a TLS handshake or certificate refusal are `auth_tls`.
  `memcached.auth_tls` is zero by construction: the memcached driver has no
  authentication or TLS.
- A deliberate local abort (the SCAN page cap or deadline, an `UNLINK`-driven
  abort of a walk) and an operation detached by a finished request are not
  backend errors and count nothing; a detached operation never counts,
  including a suspended `SSCAN` walk whose read timer fired before the
  request ended.

Slots remain in registration order after removal from a newer
configuration, until a new mapping replaces the zone (restart, or a reload
that changes the zone `SIZE`). Disabled registration emits
an empty array and zero drops. Scrapes never register or rename identities.

The four additional counter families and their exact HELP strings are:

<!-- markdownlint-disable MD013 -- fixed public family declarations -->

| Family | Labels in wire order | HELP |
| --- | --- | --- |
| `cache_turbo_vhost_registry_drops_total` | `zone` | Canonical vhost identities refused by the bounded registry. |
| `cache_turbo_vhost_requests_total` | `zone`, `vhost`, `result` | Cache requests by canonical vhost and result. |
| `cache_turbo_vhost_backend_errors_total` | `zone`, `vhost`, `backend`, `reason` | Backend errors by canonical vhost, backend and reason. |
| `cache_turbo_vhost_key_nodes_created_total` | `zone`, `vhost` | New L1 key nodes created by requests bound to the canonical vhost; in every scrape the sum over vhosts is at most cache_turbo_key_nodes_created_total until a counter wraps (32-bit builds only; 64-bit counters do not wrap in practice). |

<!-- markdownlint-enable MD013 -->

`result` is exactly `hit` or `miss`; backend/reason pairs are the fixed JSON
pairs above. A cached entry that may not answer the request (for example a
credentialed request against an entry without RFC 9111 section 3.5 reuse
authorization) counts as absent: the request is a `miss`, in the zone and in the
vhost. An entry that is stored between the lookup and the serve step, and that
the serve step then refuses, goes to origin and counts as a vhost `miss`; the
legacy zone `hits` counter keeps its existing classification. Every cache-eligible request lands in exactly one of
`hit` or `miss`, with one exception: an `only-if-cached` request that neither
cache can answer gets a 504 that counts in neither the zone `hits`/`misses`
nor the vhost `hit`/`miss` totals (one that also asks for revalidation with
`no-cache` counts as a `miss` in both). The rest land by whether the request
was answered from cache: any stale serve
(plain stale, background-refresh stale, the stale-breaker serve and the
cold-wait stale-if-error serve) counts as a vhost `hit`, while the breaker
probe that leaves for the origin and an inline stale regeneration count as a
vhost `miss`. A stale serve whose serve step declines goes to origin and counts
as one `miss`. The zone counters are unchanged: `stale_serves` stays a separate
zone total, so per-vhost `hit` + `miss` is not a per-zone `hits` + `misses`
total. The breaker probe and the inline stale regeneration bump no zone counter
and a fresh serve declined after the lookup stays a zone `hit`, while each is one
vhost `miss`. Drops have one sample per zone, including disabled zones. A drop
counts one refused distinct identity per configuration load (start or reload).
An identity is refused when the registry is at capacity, or on a reload that
reuses the mapping when the slab has no room for its slot or the registry
table: cached entries own that memory, so the reload proceeds without evicting
entries and leaves the identity unbound. An implicit registry also refuses
identities at startup or reload when it cannot allocate without consuming
protected free pages. A fresh mapping with an
explicit `vhosts=N` that cannot hold its slots still fails startup. Drops count
per configuration load,
not distinct identities over the zone lifetime: an identity that stays
unregistered adds one drop on every later reload. A reload that reuses the
mapping registers identities and counts drops only when nginx commits the new
configuration (module init); a reload rejected after zone init (a later zone
or a listening socket fails) leaves the slots, count, drops and running
bindings unchanged and allocates no registry memory. Empty
registries still emit HELP and TYPE for all three families. OpenMetrics uses
the same samples followed by exactly one `# EOF` line, but its `# HELP` and
`# TYPE` lines name each counter family without the `_total` suffix (for
example `cache_turbo_vhost_requests`); samples keep the `_total` name.
OpenMetrics HELP text escapes backslash, double quote and newline as `\\`,
`\"` and `\n`. Prometheus text keeps the suffixed name on HELP and TYPE and
the raw HELP bytes.

On each scrape an aligned request-pool allocation is bounded by configured
capacity (at most 1024). Under the zone mutex the exporter captures count,
drops and slot/identity references together. Shared slots and identity bytes
are immutable and remain mapped throughout old-worker requests, so references
remain valid across a concurrent reload. After unlock it loads each native
atomic counter once into the request snapshot. Both budget measurement and
writing use that snapshot; formatting takes no shared mutex. These independent
counter samples are not a transaction or simultaneous across fields. A later
registry append belongs to the next scrape. The exact writer measures every
fixed series and escaped label at full counter width, checks size arithmetic,
and refuses overflow or short buffers. Allocation failures return 500 without
a partial response. GET and HEAD compute the same bytes and Content-Length;
the shared sender suppresses the HEAD body.

The focused schema and admin writer tests exercise this source contract and
its allocation/error paths. Zero counters do not establish request/backend
attribution; native Host/SNI, reload and concurrent-worker export acceptance
remain separate feature gates.

## Crawler export

The `crawler` object follows the zone and vhost fields. These instance-wide
values have no zone or vhost labels. The runs family labels each sample with
one of the six fixed results. See the [crawler metrics table](../README.md#crawler-metrics)
for the names, units and reset rules.

`crawl:crawl_record` updates the result, counters and both gauges under the
crawler slab mutex just before the completion notice. The admin handler
copies the snapshot once under that same mutex without holding a cache-zone
lock. Rendering uses the copy in all three formats and does not change any
crawler state.

## Backend reachability log

The `backend_errors` counters say how often a backend failed; the reachability
log says, once per outage, that a backend is unreachable for a vhost, repeats
that at a bounded rate, and says when it came back. Records go to the cycle
error log (`error_log`), never to a request log, so no client, request line,
`Host` header or upstream address can be appended to them.

Reachability logging requires a registered vhost identity. A zone with
`vhosts=0` emits no reachability records, even with logging enabled. If a
registry cannot fit an identity, that identity also emits no records. Check
the exported `vhost_registry_drops` counter and the zone's configured
vhost capacity before interpreting a quiet log as evidence of health.

Directive: `cache_turbo_backend_log_interval off|TIME` in `http`, `server` or
`location` (default `60s`, accepted `1s`..`1h`, `0s` and anything above `1h`
are rejected, `off` writes no records). The value in force for the request's
location is used.

### Record kinds

The prefix is `cache_turbo: backend `. The `%V` fields are the configured zone
name and the vhost identity of the slot (see [Configured vhost
identities](#configured-vhost-identities)); `backend` is `redis`, `memcached`
or `origin`.

The zone and vhost values use JSON string escaping. A quoted value that
would exceed 768 bytes is replaced as a whole by the unquoted token `-`,
so the record fits the error log without cutting an escape or field.

| Kind | Level | Exact format |
|---|---|---|
| unreachable | `error` | `cache_turbo: backend unreachable: zone="ZONE" vhost="VHOST" backend=BACKEND reason=REASON` |
| still unreachable | `error` | `cache_turbo: backend still unreachable: zone="ZONE" vhost="VHOST" backend=BACKEND reason=REASON outage=Ns suppressed=K` |
| recovered | `notice` | `cache_turbo: backend recovered: zone="ZONE" vhost="VHOST" backend=BACKEND outage=Ns suppressed=K` |

Set the cycle's `error_log` level to `notice` or more verbose to see recovery
records. A level of `warn` or `error` still shows the outage errors but filters
out recovery notices.

`REASON` identifies the failure that produced the record. Redis and
memcached can report `connect`, `timeout`, `protocol` or `transport`. Only
Redis can report `auth_tls`, and the origin reports `transport`. For L2,
`transport` means a terminal read error or EOF after some reply bytes
arrived but before the exchange completed. Those failures still increment
the existing `other` metric, not a new transport counter.
`outage=Ns` is the whole seconds since the outage opened,
measured in milliseconds before rounding down. The native monotonic clock
distinguishes earlier observations across timer rollover within its signed
half range.
`suppressed=K` is the cumulative number of terminal reachability failures
after the opening failure. A summary includes the failure that triggered
it, and a recovery reports the final total. This is not a count of lost
log records. The count saturates at 4,294,967,294.

Never logged: the endpoint host or address, the port, any password or `AUTH`
value, a DSN or URL, the request URI, the cache key, the `Host` header, the
client address, or any text taken from the request or the reply. The record
formatter has no access to the endpoint configuration or the request.

### Rate-limit semantics

- The first failure of a closed bucket opens the outage and queues one
  `unreachable` record (none when the interval is `off`).
- Later failures count. A `still unreachable` record is due only after the
  interval in force for the current location has elapsed since the previous
  record for that (zone, vhost, backend) finished, or since the outage opened
  if no record was written. No new summary is due while that outage's opening
  record or previous summary is queued or being written.
- The interval is measured on the monotonic clock shared by all workers, so a
  wall-clock step does not change record spacing.
- `off` neither queues nor writes records, but it still updates outage
  state. Switching the interval off does not cancel records already
  admitted by enabled locations.
- A reload that reuses the zone keeps an open outage and its last-record
  mark: new workers continue the summaries and the first proven success logs
  one `recovered` with the original start.

### Recovery semantics

Each (vhost, backend) pair has its own outage. Only a proven success of the
same backend for the same vhost closes it, with exactly one `recovered`
record when enabled. An admitted summary remains ahead of that recovery.
An observation that has not admitted a summary cannot produce one after its
outage closes.
If an enabled success reaches admission while the FIFO is full, it reserves
that generation's recovery until an enabled success can queue it. An `off`
success cannot cancel that reservation or write to the log. If `off` closes
the generation first, it closes silently.

A proven success is one of the following.

- Redis and memcached: a reply that was framed cleanly at its boundary
  (a hit, a miss or a stored acknowledgement).
- Redis also accepts a SCAN or SSCAN walk that reaches a validated zero
  cursor. A partial, failed or detached walk does not prove recovery.
- Origin: a response header that is not a transport failure.

L1 hits, connect-backoff skips, a framed error reply or a local failure
(`other`), other backends and other vhosts neither open nor close an outage.
The backoff skip is not a failure: the failure that started the backoff
already owns the record.

### Slow log destinations

Each zone, vhost and backend bucket shares a four-record FIFO, including
the record being written. Separate outages never merge, even when their
records have the same text. One worker takes responsibility for draining a
bucket in order to its cycle log. That worker can still stall in nginx's
synchronous log write. Competing workers can queue records without waiting
for the sink while the bucket has room. When the FIFO is full, only calls
that need to add a record to that bucket wait for room instead of losing
records. A permanently stalled sink can therefore block those calls.

A proven success or repeat failure at an enabled location can take over
pending records in its bucket without making a new record. If the previous
emitter died, the new one retries the unacknowledged head. A destination may
see a duplicate if the previous write reached it before the worker died.
The queue is not persistent and does not change nginx's log-level filtering
or write-error handling.

### Origin 5xx proves reachability

An origin that answers `5xx` was reachable: it counts in `http_5xx` and in
`backend_errors` as before and can log `recovered` for an open outage. It
never logs `unreachable` or `still unreachable`. A transport failure opens
or extends an origin outage only when nginx identifies a failed attempt at
an upstream endpoint. A final no-live-peer result can carry forward the
immediately preceding failure in the same upstream group. Local setup and
selection-only errors do not vote. This does not change counters or stale
serving.

### Passive-health limits

The records reflect observed request traffic only. There is no active probing,
health-check connection or timer. A backend that is down while no request
needs it logs nothing new, and an idle backend never logs `recovered` until a
request reaches it and succeeds; the `outage=` age of that eventual record
then includes the idle time. Low traffic can make summaries less frequent.
For each (zone, vhost, backend) bucket, the reporting location's effective
interval sets the minimum spacing between `still unreachable` summaries.

## Admin and purge replies

This covers the admin location and `PURGE`. A reply the module writes is JSON,
except the Prometheus text of the stats.
A failed or partial outcome carries `"complete":false`, and every failed one
except a partial warm and a purge with index writes still outstanding also
carries an `"error"` string or an `"l2"` state.
Success bodies keep their fields. "L2 down" is `503` on `PURGE`, `?key=`,
`?tag=` and `?all=1`; with auto-Vary and Redis a `PURGE` can answer `500`, see the
table. Every one of these replies, including the `401`/`403` of
`allow`/`deny` or `auth_basic`, carries `Cache-Control: no-store`. A reply of an
earlier phase (`return`, `limit_req`) does not.

A state-changing request (`POST`, `PUT`, `DELETE` on the admin location, or
`PURGE`) from another website is refused with `403`
`{"error":"cross-site request refused","complete":false}` and changes nothing.
"Another website" means `Sec-Fetch-Site: cross-site` or `same-site`, or an
`Origin` whose host and port differ from the request `Host` (the `:authority`
of HTTP/2 and HTTP/3), compared without case, with the default port of the
`Origin` scheme ignored. `Origin: null` is foreign. `X-Forwarded-Host` is not
read. A request with neither header is not affected.

| Verb | Outcome | Status | Body |
| --- | --- | --- | --- |
| `GET`/`HEAD` stats | done | 200 | stats JSON or Prometheus text |
| `GET`/`HEAD` stats | bad `format` | 400 | `error`, `complete:false` |
| `POST ?action=autotune&value=1` | done | 200 | stats JSON |
| `POST ?action=autotune&value=1` | bad `format` | 400 | `error`, `complete:false` |
| `?all=1` | done, or nothing to drop | 200 | `{"purged":N}` |
| `?all=1` | L1 not emptied, or L2 walk unfinished | 500 | `purged`, `l1` and/or `l2:"incomplete"`, `reason` for L2, `error`, `complete:false` |
| `?all=1` | L2 down | 503 | `purged`, `l2:"unavailable"`, `error`, `complete:false` |
| `?all=1` | L2 cannot list its keys (memcached) | 200 | `purged`, `l2:"unsupported"`, `complete:false` |
| `?key=` | done, or nothing found | 200 | `{"purged":N}` |
| `?key=` | L2 down, delete refused or not sent | 503 | `error`, `complete:false` |
| `?key=` | empty key | 400 | `error`, `complete:false` |
| `?tag=` | done, or nothing found | 200 | `{"purged":N}` |
| `?tag=` | done, but index writes are still outstanding | 200 | `purged`, `complete:false` |
| `?tag=` | walk unfinished | 500 | `purged`, `l2:"incomplete"`, `error`, `complete:false` |
| `?tag=` | L2 down (nothing read) | 503 | `purged`, `l2:"unavailable"`, `error`, `complete:false` |
| `?tag=` | L2 cannot do it (no Redis) | 400 | `error`, `complete:false` |
| `?tag=` | empty, too long or malformed tag | 400 | `error`, `complete:false` |
| `?url=`, `?url_file=` | done | 200 | `{"warmed":N}` |
| `?url=`, `?url_file=` | entries skipped, or list cut at `cache_turbo_warm_max` | 200 | `warmed`, `skipped`, `truncated`, `complete:false` |
| `?url=`, `?url_file=` | empty argument | 400 | `error`, `complete:false` |
| `?url_file=` | refused (no `cache_turbo_warm_dir`, or path not allowed) | 403 | `error`, `complete:false` |
| `?url_file=` | unreadable, too large, or cannot be scheduled | 500 | `error`, `complete:false` |
| `POST`/`PUT`/`DELETE` | none of the arguments above | 400 | `error`, `complete:false` |
| `PURGE` | done, or nothing found | 200 | `{"purged":N}`; `N` includes the base entry |
| `PURGE` | done, but auto-Vary index writes are still outstanding | 200 | `purged`, `complete:false` |
| `PURGE` | L2 down, delete refused or not sent, except as in the next row | 503 | `error`, `complete:false` |
| `PURGE` | auto-Vary: variants not all invalidated, or (Redis) the base delete failed and the variant walk was dispatched, even if its first command failed | 500 | `purged`, `l2:"incomplete"`, `error`, `complete:false` |
| any state change | sent by another website | 403 | `error`, `complete:false` |
| any | refused by `allow`/`deny` or auth | 401/403 | nginx error page |
| admin | method not allowed | 405 | nginx error page |

A `500` from an allocation failure has an nginx error page instead of JSON.
The JSON `400` replies are sent directly, so `error_page 400` does not apply to
them.
