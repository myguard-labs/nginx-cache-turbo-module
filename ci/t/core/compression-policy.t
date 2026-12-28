# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause

use lib 'ci/t/lib';
use CacheTurbo qw( ct_origin_port );
use Test::Nginx::Socket 'no_plan';

repeat_each(1);

our $Origin = ct_origin_port();
our $HttpConfig = <<"EOC";
    cache_turbo_zone main 16m;
    server {
        listen 127.0.0.1:$Origin;
        location /renew/ {
            if (\$http_if_none_match = '"fresh"') {
                add_header Cache-Control "public, max-age=60" always;
                add_header ETag '"fresh"' always;
                add_header Set-Cookie \$arg_cookie always;
                return 304;
            }
            add_header Cache-Control "public, max-age=1";
            add_header ETag '"fresh"';
            return 200 "origin\n";
        }
        location / {
            add_header Cache-Control \$arg_policy;
            add_header Set-Cookie \$arg_cookie;
            return 200 "origin\n";
        }
    }
EOC

our $Config = <<"EOC";
    add_header X-Policy \$cache_turbo_compression always;
    add_header X-Status \$cache_turbo_status always;
    location /page/ {
        cache_turbo main;
        cache_turbo_valid 60s;
        cache_turbo_bypass \$http_x_test_bypass;
        proxy_pass http://127.0.0.1:$Origin;
    }
    location /cookie/ {
        cache_turbo main;
        cache_turbo_valid 60s;
        cache_turbo_ignore_set_cookie test;
        proxy_pass http://127.0.0.1:$Origin;
    }
    location /ignore/ {
        cache_turbo main;
        cache_turbo_valid 60s;
        cache_turbo_cache_control ignore;
        proxy_pass http://127.0.0.1:$Origin;
    }
    location /off/ { cache_turbo off; return 200 "off\n"; }
    location /segment/ {
        cache_turbo main;
        cache_turbo_valid 60s;
        cache_turbo_key_cookie session;
        proxy_pass http://127.0.0.1:$Origin;
    }
    location /renew/ {
        cache_turbo main;
        cache_turbo_valid 1s;
        cache_turbo_stale_mult 1;
        cache_turbo_cache_control honor;
        cache_turbo_ignore_set_cookie test;
        proxy_pass http://127.0.0.1:$Origin;
    }
    location /elsewhere/ { return 200 "no cache policy\n"; }
EOC

run_tests();

__DATA__

=== TEST 1: a stored response keeps eligibility and a bypass vetoes compression
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /page/public", "GET /page/public", "GET /page/public"]
--- more_headers eval
["", "", "X-Test-Bypass: 1"]
--- response_headers eval
["X-Policy: 1\nX-Status: MISS", "X-Policy: 1\nX-Status: HIT", "X-Policy: 0\nX-Status: BYPASS"]

=== TEST 2: private and refused responses stay ineligible on every miss
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /page/private?policy=private", "GET /page/private?policy=private",
 "GET /page/nocookie?cookie=test=x", "GET /page/nostore?policy=no-store"]
--- response_headers eval
[("X-Policy: 0\nX-Status: MISS") x 4]

=== TEST 3: storage policy exceptions do not grant compression
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /cookie/allowed?cookie=test=x", "GET /cookie/allowed?cookie=test=x",
 "GET /ignore/private?policy=private", "GET /ignore/private?policy=private"]
--- response_headers eval
["X-Policy: 0\nX-Status: MISS", "X-Policy: 0\nX-Status: HIT",
 "X-Policy: 0\nX-Status: MISS", "X-Policy: 0\nX-Status: HIT"]

=== TEST 4: explicit off applies a veto and an unrelated location has no policy
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /off/no-cache", "GET /elsewhere/uncached"]
--- response_headers eval
["X-Policy: 0", "X-Policy:"]

=== TEST 5: a keyed cookie variant still caches with compression vetoed
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /segment/example", "GET /segment/example", "GET /segment/example"]
--- more_headers eval
["", "Cookie: session=one", "Cookie: session=one"]
--- response_headers eval
["X-Policy: 1\nX-Status: MISS", "X-Policy: 0\nX-Status: MISS", "X-Policy: 0\nX-Status: HIT"]

=== TEST 6: revalidation without a new privacy signal preserves local eligibility
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /renew/eligible", "GET /renew/eligible", "GET /renew/eligible"]
--- more_headers eval
["", 'If-None-Match: "fresh"', ""]
--- wait: 2
--- error_code eval
[200, 304, 200]
--- response_headers eval
["X-Policy: 1", "X-Policy: 0", "X-Policy: 1\nX-Status: HIT"]

=== TEST 7: an allowed Set-Cookie on a 304 revokes compression eligibility
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /renew/cookie?cookie=test=x", "GET /renew/cookie?cookie=test=x",
 "GET /renew/cookie?cookie=test=x"]
--- more_headers eval
["", 'If-None-Match: "fresh"', ""]
--- wait: 2
--- error_code eval
[200, 304, 200]
--- response_headers eval
["X-Policy: 1", "X-Policy: 0", "X-Policy: 0\nX-Status: HIT"]
