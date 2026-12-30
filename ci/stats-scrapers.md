# Stats scraper fixtures

These collector configurations belong to the CI harness. They scrape a
loopback fixture server's `/good` and `/bad` paths and send results back to
that server; they are not drop-in production configurations.

To adapt `prometheus.yml`, `vmagent.yml`, `alloy.alloy`, `otel-contrib.yml`,
`telegraf-prometheus.toml` or `telegraf-json.toml`, point the scrape at your
admin location, such as `/_cache` with `format=prometheus`. Remove the
bad-target job and configure your own output.

For deployment examples, see the [dashboard guide](../contrib/README.md).

## What CI checks

CI scrapes captured `/stats` fixtures, served on loopback, with five
collectors: Prometheus, VictoriaMetrics vmagent, Grafana Alloy, OpenTelemetry
Collector Contrib and Telegraf. Each one reads the Prometheus text format and
the OpenMetrics format; Telegraf also reads the JSON format. That makes 11
scrape legs. Prometheus, Alloy and the OpenTelemetry Collector negotiate
OpenMetrics through their `Accept` header. vmagent and Telegraf are sent
OpenMetrics regardless of what they ask for, so CI tests their OpenMetrics
parsers, not negotiation. The image pins are in
[`ci/tools/stats_scrapers.py`](tools/stats_scrapers.py). The
[stats-scrapers workflow](../.github/workflows/stats-scrapers.yml) runs the legs
over the captured `/stats` fixtures in `ci/tests/fixtures/stats-capture/`.

The job checks two things:

- Every fixture sample arrives with its exact name, labels and value, no
  other sample arrives, and no sample arrives twice at the same timestamp.
  Values are compared across all scrapes of the run, not per scrape.
- A malformed copy of the same fixture produces the behaviour recorded for
  that collector. Every collector except vmagent rejects the whole scrape.
  vmagent on Prometheus text drops only the bad sample and forwards the rest;
  on OpenMetrics without `# EOF` it accepts all samples. These are observed
  collector behaviours, not a guarantee made by the module.
