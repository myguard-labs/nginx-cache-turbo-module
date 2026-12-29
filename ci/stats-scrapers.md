# Stats scraper fixtures

These collector configurations belong to the CI harness. They scrape a
loopback fixture server's `/good` and `/bad` paths and send results back to
that server; they are not drop-in production configurations.

To adapt `prometheus.yml`, `vmagent.yml`, `alloy.alloy`, `otel-contrib.yml`,
`telegraf-prometheus.toml` or `telegraf-json.toml`, point the scrape at your
admin location, such as `/_cache` with `format=prometheus`. Remove the
bad-target job and configure your own output.

For deployment examples, see the [dashboard guide](../contrib/README.md).
