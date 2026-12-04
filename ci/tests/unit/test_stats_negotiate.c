/* Copyright (C) 2026 Thijs Eilander. BSD-2-Clause. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngx_http_cache_turbo_negotiate.h"

#define OM "application/openmetrics-text"
#define TEXT "text/plain"
#define U(s) ((const unsigned char *) (s))
static unsigned checks;

static void
check(int ok, const char *name)
{
    checks++;
    if (!ok) {
        (void) fprintf(stderr, "FAIL: %s\n", name);
        exit(1);
    }
}

static void
header(ct_stats_negotiate_t *s, const char *v)
{
    (void) ct_stats_negotiate_header(s, U("AcCePt"), 6, U(v), strlen(v));
}

static ct_stats_format_t
select_format(const char *query, const char *accept)
{
    ct_stats_negotiate_t s;
    ct_stats_negotiate_init(&s, U(query), strlen(query));
    if (accept != NULL) {
        header(&s, accept);
    }
    return ct_stats_negotiate_final(&s);
}

/* Controls target named observable assertions, always against the real header. */
static void
query_precedence(void)
{
    ct_stats_negotiate_t s;
    ct_stats_negotiate_init(&s, U("format=prometheus"), 17);
    /* Directly seed tentative scores too: finalization must enforce precedence. */
    s.om_q = 1000;
    check(ct_stats_negotiate_final(&s) == CT_STATS_PROMETHEUS,
          "query-precedence");
    check(select_format("format=json", OM) == CT_STATS_JSON,
          "json-query-precedence");
    check(select_format("format=prometheus", OM) == CT_STATS_PROMETHEUS,
          "prometheus-query-precedence");
    check(select_format("format=prometheus", NULL) == CT_STATS_PROMETHEUS,
          "prometheus-no-accept");
    check(select_format("format=json", "malformed") == CT_STATS_JSON,
          "explicit-malformed-bypass");
    ct_stats_negotiate_init(&s, U("format=prometheus"), 17);
    check(!ct_stats_negotiate_header(&s, NULL, 6, NULL, SIZE_MAX)
          && s.reason == CT_NEGOTIATE_OK
          && ct_stats_negotiate_final(&s) == CT_STATS_PROMETHEUS,
          "explicit-oversize-bypass");
    ct_stats_negotiate_init(&s, U("format=json"), 11);
    check(!ct_stats_negotiate_part(&s) && s.parts == 0,
          "explicit-traversal-bypass");
}

static void
query_byte_limit(void)
{
    ct_stats_negotiate_t s;
    unsigned char b[8193];
    memset(b, 'x', sizeof(b));
    ct_stats_negotiate_init(&s, b, sizeof(b));
    check(ct_stats_negotiate_final(&s) == CT_STATS_INVALID_QUERY
          && s.reason == CT_NEGOTIATE_QUERY_LIMIT, "query-byte-limit");
    ct_stats_negotiate_init(&s, b, 8192);
    check(ct_stats_negotiate_final(&s) == CT_STATS_JSON
          && s.reason == CT_NEGOTIATE_OK, "query-8192");
    ct_stats_negotiate_init(&s, b, 8191);
    check(s.reason == CT_NEGOTIATE_OK, "query-8191");
    ct_stats_negotiate_init(&s, NULL, SIZE_MAX);
    check(s.reason == CT_NEGOTIATE_QUERY_LIMIT, "query-oversized-null");
}

static void
aggregate_member_limit(void)
{
    ct_stats_negotiate_t s;
    unsigned i;
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM "," OM);
    for (i = 0; i < 29; i++) {
        header(&s, "x/y");
    }
    check(s.members == 31 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "aggregate-members-31");
    header(&s, "x/y");
    check(s.members == 32 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "aggregate-members-32");
    /* Still only 32 fields: this must trip the member cap, not the field cap. */
    header(&s, "x/y");
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT
          && s.members == 32 && s.fields == 32
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON,
          "aggregate-member-limit");
}

static void
aggregate_member_reset(void)
{
    ct_stats_negotiate_t s;
    unsigned i;
    ct_stats_negotiate_init(&s, NULL, 0);
    for (i = 0; i < 17; i++) {
        header(&s, OM ",x/y");
    }
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON,
          "aggregate-member-reset");
}

static void
aggregate_byte_limit(void)
{
    ct_stats_negotiate_t s;
    unsigned char b[8193];
    memset(b, ' ', sizeof(b));
    memcpy(b, OM, sizeof(OM) - 1);
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, b, 8191);
    check(s.bytes == 8191 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "accept-8191");
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, U(""), 0);
    check(s.bytes == 8191 && s.reason == CT_NEGOTIATE_OK, "empty-byte-cost");
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, b, 8192);
    check(s.bytes == 8192 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "accept-8192");
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, b, 4096);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, b, 4096);
    check(s.bytes == 8192 && s.members == 2
          && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "split-accept-8192");
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, U(" "), 1);
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT && s.bytes == 8192
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON,
          "aggregate-byte-limit");
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, b, 8193);
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT, "unsplit-accept-8193");
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, NULL, SIZE_MAX);
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT, "accept-oversized-null");
}

static void
queries(void)
{
    static const char *const ignored[] = {
        "", "foo=bar", "&&", "%66ormat=json", "xformat=prometheus",
        "format+name=json", "x=1;format=prometheus"
    };
    static const char *const invalid[] = {
        "format", "format=", "format=unknown", "format=JSON", "format=%6ason",
        "format=json&format=json", "format=json&x=1&format=prometheus",
        "format=json&format", "format=bad&format=json", "format=json=",
        "format=json+", "format=json;", "format=json%00", "format=json%20",
        "FORMAT=PROMETHEUS", "Format=Json", "format=json&FORMAT=prometheus"
    };
    size_t i;
    ct_stats_negotiate_t s;
    unsigned char query[] = {'!', 'f','o','r','m','a','t','=','j','s','o','n','!'};
    unsigned char media[] = {'!', 't','e','x','t','/','p','l','a','i','n','!'};
    for (i = 0; i < sizeof(ignored) / sizeof(ignored[0]); i++) {
        check(select_format(ignored[i], OM) == CT_STATS_OPENMETRICS,
              "raw-unrecognized-query");
    }
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        check(select_format(invalid[i], OM) == CT_STATS_INVALID_QUERY,
              "raw-invalid-query");
    }
    /* The key folds case like the base ngx_http_arg() dispatch. */
    check(select_format("FORMAT=prometheus", OM) == CT_STATS_PROMETHEUS,
          "query-key-upper");
    check(select_format("Format=json", OM) == CT_STATS_JSON, "query-key-mixed");
    check(select_format("&x=1&&format=prometheus&&x=2&", "bad")
          == CT_STATS_PROMETHEUS, "raw-ignored-neighbors");
    ct_stats_negotiate_init(&s, query + 1, sizeof(query) - 2);
    check(ct_stats_negotiate_final(&s) == CT_STATS_JSON
          && s.explicit_format && query[0] == '!' && query[12] == '!',
          "query-length-canaries");
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept!"), 6,
                                   media + 1, sizeof(media) - 2);
    check(ct_stats_negotiate_final(&s) == CT_STATS_PROMETHEUS
          && media[0] == '!' && media[11] == '!', "accept-length-canaries");
    ct_stats_negotiate_init(&s, NULL, 1);
    check(s.reason == CT_NEGOTIATE_QUERY_INVALID, "nonempty-null-query");
    check(!ct_stats_negotiate_part(&s)
          && !ct_stats_negotiate_header(&s, NULL, 6, NULL, SIZE_MAX)
          && ct_stats_negotiate_final(&s) == CT_STATS_INVALID_QUERY,
          "query-error-sticky");
}

static void
media(void)
{
    static const struct { const char *v; ct_stats_format_t f; } cases[] = {
        {"", CT_STATS_JSON}, {OM, CT_STATS_OPENMETRICS},
        {"APPLICATION/OPENMETRICS-TEXT", CT_STATS_OPENMETRICS},
        {"TEXT/PLAIN", CT_STATS_PROMETHEUS},
        {OM ";version=1.0.0;charset=UTF-8", CT_STATS_OPENMETRICS},
        {TEXT ";version=\"0.0.4\";CHARSET=\"Utf-8\"", CT_STATS_PROMETHEUS},
        {OM ";q=0.2," TEXT ";q=0.8", CT_STATS_PROMETHEUS},
        {TEXT ";q=0.8," OM ";q=0.2", CT_STATS_PROMETHEUS},
        {TEXT ";q=0.1," OM ";q=0.8", CT_STATS_OPENMETRICS},
        {OM ";q=0.8," TEXT ";q=0.1", CT_STATS_OPENMETRICS},
        {TEXT ";q=0.5," OM ";q=0.5", CT_STATS_OPENMETRICS},
        {OM ";q=0.001", CT_STATS_OPENMETRICS},
        {OM ";q=0.999", CT_STATS_OPENMETRICS},
        {OM ";q=1.000", CT_STATS_OPENMETRICS},
        {OM ";q=1.", CT_STATS_OPENMETRICS}, {OM ";q=0.", CT_STATS_JSON},
        {OM ";q=0," TEXT ";q=0", CT_STATS_JSON},
        {OM ";q=0.8," OM ";q=0", CT_STATS_OPENMETRICS},
        {"application/json", CT_STATS_JSON}, {"*/*", CT_STATS_JSON},
        /* JSON is the legacy default: a client naming it keeps it on ties. */
        {"application/json, text/plain, */*", CT_STATS_JSON},
        {"application/json;q=0.1, " TEXT, CT_STATS_PROMETHEUS},
        {"application/json;q=0.5," OM ";q=0.5", CT_STATS_JSON},
        {OM ";q=0.6,application/json;q=0.5", CT_STATS_OPENMETRICS},
        {"APPLICATION/JSON;charset=utf-8," TEXT, CT_STATS_JSON},
        {"application/json;charset=latin1," TEXT, CT_STATS_PROMETHEUS},
        {"application/json;q=0," TEXT, CT_STATS_PROMETHEUS},
        {"application/json;version=1.0.0," TEXT, CT_STATS_PROMETHEUS},
        {"text/*", CT_STATS_JSON}, {OM ";version=0.0.4", CT_STATS_JSON},
        {TEXT ";version=1.0.0", CT_STATS_JSON},
        {OM ";charset=latin1", CT_STATS_JSON},
        {OM ";x=y", CT_STATS_JSON}, {OM ";q=1;x=y", CT_STATS_OPENMETRICS},
        {OM ";version=1.0.0;version=bad", CT_STATS_JSON},
        {OM ";charset=utf-8;charset=bad", CT_STATS_JSON},
        {OM ";version=1.0.0;version=1.0.0", CT_STATS_OPENMETRICS},
        {OM ";q=1;version=bad;charset=bad", CT_STATS_OPENMETRICS},
        {OM ";version=\"1.0.\\0\"", CT_STATS_OPENMETRICS},
        {OM ";q=1;x=\"a\\,b\\\"c\"", CT_STATS_OPENMETRICS},
        {OM ";q=1;x=\"\x80\"", CT_STATS_OPENMETRICS},
        {OM ";q=1;x=\"a\tb\"", CT_STATS_OPENMETRICS},
        {OM ";q=1;x=\"a\\\tb\"", CT_STATS_OPENMETRICS},
        {" \t" OM " \t; \tQ \t= \t0.7 \t,\t" TEXT ";q=0.1\t",
         CT_STATS_OPENMETRICS}
    };
    static const char *const bad[] = {
        OM ";q=.5", OM ";q=00", OM ";q=-1", OM ";q=+1", OM ";q=2",
        OM ";q=1.001", OM ";q=\"1\"", OM ";q=1;q=0.5",
        OM ";q=0.1234", OM ";q=1e0", OM ";q=", OM ";q=0.a",
        OM ";", OM ";x", OM ";=x", OM ",, junk", ",x",
        OM ";q=1;x=", OM ";q=1;x=\"", OM ";q=1;x=\"x\\",
        OM ";q=1;x=\"a\r\"", OM ";q=1;x=\"a\n\"",
        OM ";q=1;x=\"a\v\"", OM ";q=1;x=\"a\177\"",
        OM ";q=1;x=\"a\\\r\"", OM ";q=1;x=\"a\\\n\"",
        OM ";q=1;x=\"a\\\177\"", OM ";q=1;x=\"a\\\x01\"", OM ";q=1;x=\"a\"b",
        OM "\r", OM "\n", OM "\177", "application/", "/plain",
        "application", "application /openmetrics-text", OM " junk"
    };
    ct_stats_negotiate_t s;
    size_t i;
    const unsigned char nul[] = OM ";q=1;x=\"a\0b\"";
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check(select_format("", cases[i].v) == cases[i].f, cases[i].v);
    }
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ct_stats_negotiate_init(&s, NULL, 0);
        header(&s, bad[i]);
        check(ct_stats_negotiate_final(&s) == CT_STATS_JSON
              && s.reason == CT_NEGOTIATE_ACCEPT_INVALID, bad[i]);
    }
    ct_stats_negotiate_init(&s, NULL, 0);
    (void) ct_stats_negotiate_header(&s, U("Accept"), 6, nul, sizeof(nul) - 1);
    check(s.reason == CT_NEGOTIATE_ACCEPT_INVALID, "quoted-nul");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM ";q=0.9"); header(&s, TEXT ";q=1"); header(&s, OM ";q=0");
    check(s.om_q == 900 && s.text_q == 1000
          && ct_stats_negotiate_final(&s) == CT_STATS_PROMETHEUS,
          "repeated-field-max");
    header(&s, "bad");
    check(ct_stats_negotiate_final(&s) == CT_STATS_JSON,
          "later-malformed-discards-score");
    check(!ct_stats_negotiate_part(&s)
          && !ct_stats_negotiate_header(&s, NULL, 6, NULL, SIZE_MAX)
          && s.reason == CT_NEGOTIATE_ACCEPT_INVALID, "accept-error-sticky");
}

/* RFC 9110 quoted-pair decoding (5.6.4) for recognized parameters. */
static void
quoted_decoded(void)
{
    check(select_format("", OM ";version=\"1\\.0.0\"") == CT_STATS_OPENMETRICS,
          "quoted-pair-version");
    check(select_format("", TEXT ";version=\"0.0.\\4\";charset=\"\\u\\t\\f-8\"")
          == CT_STATS_PROMETHEUS, "quoted-pair-text");
    check(select_format("", OM ";version=\"1.0.0\\\\\"") == CT_STATS_JSON,
          "quoted-pair-extra-byte");
    check(select_format("", OM ";version=\"1.0.\"") == CT_STATS_JSON,
          "quoted-short-value");
    check(select_format("", OM ";version=\"\\1\\.\\0\\.\\1\"") == CT_STATS_JSON,
          "quoted-pair-wrong-version");
}

/* Scheme echoed in the OpenMetrics Content-Type for one query + Accept. */
static unsigned
echoed_escaping(const char *query, const char *accept)
{
    ct_stats_negotiate_t s;
    ct_stats_negotiate_init(&s, U(query), strlen(query));
    if (accept != NULL) {
        header(&s, accept);
    }
    return ct_stats_negotiate_escaping(&s, ct_stats_negotiate_final(&s));
}

/* Prometheus 3 offers OpenMetrics 1.0.0 with a name escaping scheme. */
static void
escaping(void)
{
    ct_stats_negotiate_t s;
    check(echoed_escaping("", OM ";version=1.0.0;escaping=allow-utf-8")
          == CT_ESCAPING_ALLOW_UTF_8, "echo-allow-utf-8");
    check(echoed_escaping("", OM ";version=1.0.0;escaping=underscores")
          == CT_ESCAPING_UNDERSCORES, "echo-underscores");
    check(echoed_escaping("", OM ";version=1.0.0;ESCAPING=\"values\"")
          == CT_ESCAPING_VALUES, "echo-values-quoted");
    /* Default: no escaping requested, nothing echoed. */
    check(echoed_escaping("", OM) == CT_ESCAPING_NONE, "echo-default-none");
    check(echoed_escaping("", NULL) == CT_ESCAPING_NONE, "echo-no-accept");
    /* Only the winning OpenMetrics range counts (equal specificity here, so
     * the higher weight wins). */
    check(echoed_escaping("", OM ";escaping=values;q=0.4," OM ";version=1.0.0;q=0.8")
          == CT_ESCAPING_NONE, "echo-loser-range-ignored");
    check(echoed_escaping("", OM ";version=1.0.0;q=0.4," OM ";escaping=values;q=0.8")
          == CT_ESCAPING_VALUES, "echo-winner-range");
    /* Not OpenMetrics, rejected scheme, or explicit/invalid selection. */
    check(echoed_escaping("", TEXT ";q=0.9,"
                          OM ";escaping=values;q=0.1") == CT_ESCAPING_NONE,
          "echo-text-wins");
    check(echoed_escaping("", OM ";escaping=dots") == CT_ESCAPING_NONE,
          "echo-rejected-scheme");
    check(echoed_escaping("format=prometheus", OM ";escaping=values")
          == CT_ESCAPING_NONE, "echo-explicit-format");
    check(echoed_escaping("", OM ";escaping=values,bad;") == CT_ESCAPING_NONE,
          "echo-malformed-accept");
    /* Conflicting repeats cannot both hold: the range is unsupported and the
     * text alternative wins; an identical repeat stays supported. */
    check(echoed_escaping("", OM ";escaping=values;escaping=underscores,"
                          TEXT ";q=0.5") == CT_ESCAPING_NONE,
          "echo-conflict-escaping");
    check(select_format("", OM ";escaping=values;escaping=underscores,"
                        TEXT ";q=0.5") == CT_STATS_PROMETHEUS,
          "conflict-escaping-selects-text");
    check(echoed_escaping("", OM ";escaping=values;escaping=values")
          == CT_ESCAPING_VALUES, "echo-repeat-same-escaping");
    check(select_format("", OM ";version=1.0.0;escaping=allow-utf-8")
          == CT_STATS_OPENMETRICS, "escaping-allow-utf-8");
    check(select_format("", OM ";version=1.0.0;escaping=underscores")
          == CT_STATS_OPENMETRICS, "escaping-underscores");
    check(select_format("", OM ";version=1.0.0;ESCAPING=\"values\"")
          == CT_STATS_OPENMETRICS, "escaping-values-quoted");
    check(select_format("", OM ";version=1.0.0;escaping=dots") == CT_STATS_JSON,
          "escaping-dots-rejected");
    check(select_format("", OM ";version=1.0.0;escaping=Allow-UTF-8") == CT_STATS_JSON,
          "escaping-value-case");
    check(select_format("", OM ";version=1.0.0;escaping=bogus") == CT_STATS_JSON,
          "escaping-unknown");
    check(select_format("", OM ";version=0.0.1;escaping=allow-utf-8") == CT_STATS_JSON,
          "escaping-unsupported-version");
    check(select_format("", TEXT ";version=0.0.4;escaping=allow-utf-8") == CT_STATS_JSON,
          "escaping-text-rejected");
    /* Prometheus 3 default scrape_protocols Accept header. */
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;"
           "encoding=delimited;q=0.6,application/openmetrics-text;version=1.0.0;"
           "escaping=allow-utf-8;q=0.5,application/openmetrics-text;version=0.0.1;q=0.4,"
           "text/plain;version=1.0.0;escaping=allow-utf-8;q=0.3,"
           "text/plain;version=0.0.4;q=0.2,*/*;q=0.1");
    check(s.reason == CT_NEGOTIATE_OK && s.om_q == 500 && s.text_q == 200
          && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "prometheus-default-scrape");
}

/* RFC 9110 12.5.1: the most specific matching range takes precedence. */
static void
specificity(void)
{
    ct_stats_negotiate_t s;
    check(select_format("", OM ";q=1," OM ";version=1.0.0;q=0," TEXT
                        ";version=0.0.4;q=0.5") == CT_STATS_PROMETHEUS,
          "specific-q0-overrides-broad");
    check(select_format("", OM ";version=1.0.0;q=0," OM ";q=1") == CT_STATS_JSON,
          "specific-first-q0");
    check(select_format("", OM ";version=1.0.0;q=0.2," OM ";q=1," TEXT ";q=0.5")
          == CT_STATS_PROMETHEUS, "specific-low-q");
    check(select_format("", OM ";q=1," OM ";version=0.0.1;q=0") == CT_STATS_OPENMETRICS,
          "nonmatching-specific-ignored");
    check(select_format("", OM ";q=0.3," OM ";q=0.9") == CT_STATS_OPENMETRICS,
          "equal-specificity-max");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM ";charset=utf-8;q=0.4");
    header(&s, OM ";version=1.0.0;charset=utf-8;q=0.1");
    header(&s, OM ";q=1");
    header(&s, TEXT ";q=0.2");
    check(s.om_q == 100 && ct_stats_negotiate_final(&s) == CT_STATS_PROMETHEUS,
          "specific-across-fields");
    check(select_format("", "application/json;q=1,application/json;charset=utf-8;q=0,"
                        TEXT ";q=0.1") == CT_STATS_PROMETHEUS, "json-specific-q0");
}

/* RFC 9110 5.6.1.2: empty list elements are ignored, not members. */
static void
empty_elements(void)
{
    ct_stats_negotiate_t s;
    check(select_format("", OM ";version=1.0.0,," TEXT ";q=0.1")
          == CT_STATS_OPENMETRICS, "empty-middle-element");
    check(select_format("", ", ," TEXT) == CT_STATS_PROMETHEUS, "empty-leading");
    check(select_format("", TEXT ", ,\t") == CT_STATS_PROMETHEUS, "empty-trailing");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, " , ,, ");
    check(s.reason == CT_NEGOTIATE_OK && s.members == 0
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON, "empty-only");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM ",,,," TEXT);
    check(s.reason == CT_NEGOTIATE_OK && s.members == 2, "empty-not-members");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM ",,x");
    check(s.reason == CT_NEGOTIATE_ACCEPT_INVALID
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON, "empty-then-malformed");
}

static void
limits(void)
{
    ct_stats_negotiate_t s;
    char b[2048];
    unsigned i, j;
    size_t n;
    for (j = 15; j <= 17; j++) {
        n = sizeof(OM ";q=1") - 1;
        memcpy(b, OM ";q=1", n);
        for (i = 1; i < j; i++) {
            memcpy(b + n, ";x=y", 4); n += 4;
        }
        b[n] = '\0';
        check(select_format("", b) == (j <= 16 ? CT_STATS_OPENMETRICS : CT_STATS_JSON),
              "parameter-15-16-17");
        if (j == 16) {
            b[n++] = ','; memcpy(b + n, b, n - 1); b[2 * n - 1] = '\0';
            check(select_format("", b) == CT_STATS_OPENMETRICS, "two-16-param-members");
        }
    }
    for (j = 31; j <= 33; j++) {
        n = sizeof(OM) - 1;
        memcpy(b, OM, n);
        for (i = 1; i < j; i++) {
            memcpy(b + n, ",x/y", 4); n += 4;
        }
        b[n] = '\0';
        ct_stats_negotiate_init(&s, NULL, 0);
        header(&s, b);
        check(ct_stats_negotiate_final(&s)
              == (j <= 32 ? CT_STATS_OPENMETRICS : CT_STATS_JSON),
              "unsplit-members-31-32-33");
    }
    /* 32 * 16 parameters is the maximum admitted aggregate. */
    ct_stats_negotiate_init(&s, NULL, 0);
    for (i = 0; i < 32; i++) {
        header(&s, OM ";q=1;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a;x=a");
    }
    check(s.members == 32 && s.fields == 32
          && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS, "parameters-512");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM);
    for (i = 1; i < 31; i++) { header(&s, ""); }
    check(s.fields == 31 && s.reason == CT_NEGOTIATE_OK, "accept-fields-31");
    header(&s, "");
    check(s.fields == 32 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "accept-fields-32");
    header(&s, "");
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON, "accept-fields-33");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM);
    for (i = 1; i < 127; i++) {
        check(ct_stats_negotiate_header(&s, NULL, SIZE_MAX, NULL, SIZE_MAX),
              "unrelated-header-name-length-only");
    }
    check(s.headers == 127 && s.reason == CT_NEGOTIATE_OK, "headers-127");
    (void) ct_stats_negotiate_header(&s, U("Except"), 6, NULL, SIZE_MAX);
    check(s.headers == 128 && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS,
          "headers-128");
    (void) ct_stats_negotiate_header(&s, NULL, 6, NULL, SIZE_MAX);
    check(s.reason == CT_NEGOTIATE_ACCEPT_LIMIT
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON, "headers-129");
    ct_stats_negotiate_init(&s, NULL, 0);
    header(&s, OM);
    for (i = 0; i < 127; i++) { check(ct_stats_negotiate_part(&s), "part-admitted"); }
    check(s.parts == 127 && s.reason == CT_NEGOTIATE_OK, "parts-127");
    check(ct_stats_negotiate_part(&s)
          && ct_stats_negotiate_final(&s) == CT_STATS_OPENMETRICS, "parts-128");
    check(!ct_stats_negotiate_part(&s)
          && ct_stats_negotiate_final(&s) == CT_STATS_JSON, "parts-129");
    ct_stats_negotiate_init(&s, NULL, 0);
    check(ct_stats_negotiate_header(&s, U("Accept"), 6, NULL, 0)
          && s.fields == 1, "empty-null-accept");
    check(!ct_stats_negotiate_header(&s, U("Accept"), 6, NULL, 1)
          && s.reason == CT_NEGOTIATE_ACCEPT_INVALID, "nonempty-null-accept");
    ct_stats_negotiate_init(&s, NULL, 0);
    check(!ct_stats_negotiate_header(&s, NULL, 6, NULL, 0)
          && s.reason == CT_NEGOTIATE_ACCEPT_INVALID, "null-six-byte-key");
}

int
main(int argc, char **argv)
{
    if (argc == 2) {
        if (strcmp(argv[1], "query-precedence") == 0) { query_precedence(); }
        else if (strcmp(argv[1], "query-byte-limit") == 0) { query_byte_limit(); }
        else if (strcmp(argv[1], "aggregate-member-limit") == 0) { aggregate_member_limit(); }
        else if (strcmp(argv[1], "aggregate-member-reset") == 0) { aggregate_member_reset(); }
        else if (strcmp(argv[1], "aggregate-byte-limit") == 0) { aggregate_byte_limit(); }
        else if (strcmp(argv[1], "quoted-decoded") == 0) { quoted_decoded(); }
        else if (strcmp(argv[1], "escaping") == 0) { escaping(); }
        else if (strcmp(argv[1], "specificity") == 0) { specificity(); }
        else if (strcmp(argv[1], "empty-elements") == 0) { empty_elements(); }
        else { return 2; }
    } else {
        check(argc == 1, "argument-count");
        query_precedence(); query_byte_limit(); aggregate_member_limit();
        aggregate_byte_limit(); aggregate_member_reset(); queries(); media(); limits();
        quoted_decoded(); escaping(); specificity(); empty_elements();
    }
    (void) printf("stats-negotiate: %u assertions passed; size_t=%zu bits\n", checks,
           sizeof(size_t) * 8);
    return 0;
}
