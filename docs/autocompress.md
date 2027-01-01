# Cache Turbo with AutoCompress

Load both compatible dynamic modules and set `autocompress on;` for the
server. Cache Turbo keeps the identity body. AutoCompress negotiates the
wire coding with each client, on both cache fills and hits. Either relative
`load_module` order works with the integrated versions.

See [Loading the modules together](#loading-the-modules-together) for the
Rust WAF load order and optional WAF alert policy.

## WordPress, WooCommerce and JSON APIs

Add the zone and server inside `http`. Point the backend addresses at the
application. Use `cache_turbo_backend wordpress;` on WordPress sites and
`cache_turbo_backend woocommerce;` on stores. The WooCommerce preset also
includes the WordPress rules.

```nginx
cache_turbo_zone frontend 16m;

server {
    listen 80;
    autocompress on;
    proxy_set_header Accept-Encoding "";

    location / {
        cache_turbo frontend;
        cache_turbo_backend woocommerce;
        proxy_pass http://127.0.0.1:8080;
    }

    location /api/public/ {
        cache_turbo frontend;
        cache_turbo_bypass $http_authorization;
        cache_turbo_no_store $http_authorization;
        proxy_pass http://127.0.0.1:8080;
    }

    location /api/account/ {
        cache_turbo off;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

The presets pass login, admin, cart, checkout and recognized session traffic
to the origin without dynamic compression. Use the same cache bypass and
no-store predicates for any site-specific session markers. An explicit
`cache_turbo off;` also selects identity output in AutoCompress automatic
mode. Mark responses with `Cache-Control: no-transform` whenever the origin
requires identity output from the compression filter. Use `private` or
`no-store` for personalized cache policy.

Keep the backend on identity for protected traffic. The example strips the
upstream `Accept-Encoding` request header for this HTTP proxy. Retain that
setting in any location that sets its own `proxy_set_header` directives.
For FastCGI, configure the application or its server to send identity and
disable PHP output compression on sensitive routes. Turn off static
compressed files and separate response encoders on those routes.

## Check the result

Request a public page twice with `Accept-Encoding: gzip`. Both responses
should decompress to the same body, and the second should report
`X-Cache: HIT`. Send a request to the same URI without `Accept-Encoding`
and verify that the hit returns the original body. Use the deployment's
origin counter or logs to confirm one fill. Request a logged-in page, cart,
checkout or authenticated API with `Accept-Encoding: gzip` and confirm
that it goes to the origin and has no `Content-Encoding`.

The cache policy veto covers responses refused at capture time, entries
filled under `cache_turbo_cache_control ignore`, and responses that set a
cookie even when a named cookie exception lets the cache store them. Old
entries and entries imported from L2 stay plain until an eligible origin
fill on this server. Keep secrets out of public responses, especially when
reflecting request input.

## Loading the modules together

For a deployment with [Rust WAF](https://github.com/myguard-labs/nginx-rust-waf),
use this order at the top level, before `http`. Use paths for modules built
against the same nginx or Angie configuration as the daemon.

```nginx
load_module /path/to/libngx_http_waf_module.so;
load_module /path/to/libngx_http_autocompress_filter_module.so;
load_module /path/to/ngx_http_cache_turbo_module.so;
```

Rust WAF inspects the request in preaccess, before Cache Turbo can serve a hit
in precontent. On the way out, Cache Turbo captures the identity response
before AutoCompress chooses a wire encoding. AutoCompress calls the Cache
Turbo policy and conditional-response handlers registered for the current
configuration cycle.

With a Rust WAF build that exposes `$waf_request_alert`, add the predicates
below to a proxied route with WAF inspection, caching and adaptive compression
enabled. An alerted request goes to the origin and skips cache storage and
adaptive compression.

```nginx
cache_turbo_bypass $waf_request_alert;
cache_turbo_no_store $waf_request_alert;
autocompress_bypass $waf_request_alert;
```

Keep existing predicates, such as those for credentials, alongside
`$waf_request_alert`. Location-level bypass and no-store predicates replace
their corresponding inherited lists.
