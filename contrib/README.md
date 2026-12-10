# contrib/

Integration examples for running cache-turbo in production. The module does not
install them. Import them into your monitoring stack and tune the alert
thresholds to your workload.

| File | What it is |
| --- | --- |
| [`grafana-dashboard.json`](grafana-dashboard.json) | Grafana dashboard for the module's Prometheus surface. |
| [`cache-turbo-alerts.yml`](cache-turbo-alerts.yml) | Prometheus alert rules for the same scrape. |
| [`cache-turbo-identity-probe.py`](cache-turbo-identity-probe.py) | Two-identity leak probe for one URL (standard-library Python 3). |

## Verified scrapers

CI scrapes captured admin `/stats` fixtures on loopback with Prometheus,
vmagent, Grafana Alloy, OpenTelemetry Collector Contrib and Telegraf, in
Prometheus text, OpenMetrics and (for Telegraf) JSON formats. Which collectors
negotiate OpenMetrics and what the job checks are in
[Verified scrapers](../README.md#verified-scrapers). The collector configs in
[`../ci/tools/stats-scrapers/`](../ci/tools/stats-scrapers/) are CI harness
configs that scrape `/good` and `/bad` fixture paths and send results back to
the fixture server. To reuse one, point the scrape at your admin location,
remove the bad-target job and configure your own output.

## Grafana dashboard

Import `grafana-dashboard.json` in Grafana (**Dashboards → New → Import → Upload
JSON file**) and pick your Prometheus datasource. Dashboard uid is
`cache-turbo`, schema version 39.

Every panel is filtered by a `zone` template variable, so one dashboard serves
every `cache_turbo_zone` you scrape.

Panels:

- **L1 hit ratio**, **L2 hit ratio**, **Avg origin regen cost**, **Autotuned
  beta (x1000)** — headline stat tiles.
- **L1 requests/s** — hit / miss / stale.
- **L2 + origin** — L2 hit, L2 miss, refresh and eviction per second.
- **SIE serves/s** — responses served from a stale-if-error snapshot.
- **Breaker serves/s** — responses served from the circuit breaker's armed
  fallback while OPEN.
- **Origin failures/s** — origin responses the breaker recorded as failures.
- **Breaker opens/s** — CLOSED→OPEN trips.
- **Breaker state** per instance and zone — 0=closed, 1=open, 2=half-open.
- **Vhost request ratio by result** — hit and miss shares per configured vhost.
  The zone and vhost counters classify some requests differently.
- **L2 errors and backoff skips** — Redis and memcached, split by reason.
- **Origin errors** — transport failures and returned HTTP 5xx are separate.
- **Zone usage** — resident entries and slab bytes charged, reserved and configured.
  Reserved bytes include allocator overhead and slack.
- **Allocation failures, refresh failures and drops** — terminal allocation
  failures, unsuccessful background refreshes, and Vary index, tag index, tag cap
  and vhost registry drops.
- **Background refreshes in flight** — compare with the configured nonzero
  `cache_turbo_background_update_max`. A zero cap is unlimited and does not
  track in-flight refreshes.

### Prerequisites

The dashboard queries the admin endpoint's Prometheus output, so that endpoint
must be enabled and scraped:

```yaml
scrape_configs:
  - job_name: cache_turbo
    metrics_path: /_cache
    params:
      format: [prometheus]
    static_configs:
      - targets: ['nginx-host:80']
```

The endpoint's `allow`/`deny` gate applies — let your Prometheus box reach it,
keep the public out.

## Prometheus alerts

Add `contrib/cache-turbo-alerts.yml` to Prometheus's `rule_files`. The
vhost alerts retain the configured identity, instance and zone. Capacity
and breaker metrics have no vhost label, so their alerts stay per zone and
instance. Backend alerts separate transport errors from HTTP 5xx and exclude
backoff skips, which are not failed requests or failed backend operations.

The vhost hit-ratio alert requires at least one request per second before a
low ratio can fire. Dashboard ratios show no usable percentage with no
traffic. Counter queries apply `rate()` or `increase()` before aggregation
to account for resets. Set the example background refresh alert's threshold
of 8 to the nonzero limit of each applicable zone, or omit it if unlimited.
The [stats contract](../docs/admin-stats-contract.md) describes the static
vhost identity, registry capacity and limits of passive reachability signals.

From the repository root, test the rules and dashboard PromQL offline with
Prometheus 3.5.1's `promtool`:

```sh
rules="$PWD/contrib/cache-turbo-alerts.yml"
proof=$(mktemp)
trap 'rm -f "$proof"' EXIT
promtool check rules "$rules" &&
  python3 ci/tests/stats_ops_cases.py "$rules" > "$proof" &&
  promtool test rules "$proof"
```

## See also

- [Monitoring guide][monitoring]
  — the full metric table, every counter and gauge the module exports, and
  useful PromQL.
- [Root README](../README.md) — directives, configuration and behaviour.

[monitoring]: ../README.md#monitoring-prometheus--grafana

## Two-identity probe

`cache-turbo-identity-probe.py` checks that a cached URL does not hand one
user's response to another. Give it a URL and two identities, each a set of
request headers:

```sh
python3 contrib/cache-turbo-identity-probe.py https://example.com/account/ \
    -A 'Cookie: session=alice-token' -B 'Cookie: session=bob-token'
```

It primes the URL as A, fetches it as B, fetches it as A again, then does the
same with B first. Per response it records the status, the SHA-256 of the body
and the privacy headers (`Set-Cookie`, `Cache-Control` `private` / `no-store`,
`Vary`, and `X-CT-Status` when your location echoes it). The verdict compares
body hashes and `Set-Cookie` name=value pairs across the two identities over
all six fetches in request order (a body or cookie that one identity received
earlier and the other never had, is a leak, whichever round it shows up in) and checks
private/no-store responses against an `X-CT-Status` of `HIT`; `-v` also shows
the status, `Vary` and `X-CT-Status` per response. Output never contains
`Set-Cookie` values or your `-A`/`-B` header values; a cookie finding names
the cookie only (an unparsable one prints `<unnamed-cookie>`). Exit status:

- `0`, line starts with `OK`: the identities stayed separated.
- `1`, line starts with `LEAK`: one identity received the other's body or
  `Set-Cookie`, or a response that declared itself private/no-store was served
  as a cache HIT.
- `2`, line starts with `ERROR`: bad arguments, a transport failure, a response
  that is not 2xx (give the final URL, not one that redirects) or a body over
  8 MiB.

Point it at a URL whose origin answers differently per identity. If both
identities legitimately receive the same body, or the same `Set-Cookie` (a
static locale or consent cookie, say), the probe cannot tell sharing from a
leak and reports `LEAK`. `-v` prints the per-round trace. https URLs are verified against the system
trust store; there is no option to skip that. The probe sends real requests with the
headers you give it, so use test accounts.
