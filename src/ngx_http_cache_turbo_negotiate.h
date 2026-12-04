/* Copyright (C) 2026 Thijs Eilander. BSD-2-Clause. */
#ifndef NGX_HTTP_CACHE_TURBO_NEGOTIATE_H
#define NGX_HTTP_CACHE_TURBO_NEGOTIATE_H

#include <stddef.h>

#define CT_NEGOTIATE_BYTES   8192u
#define CT_NEGOTIATE_MEMBERS 32u
#define CT_NEGOTIATE_PARAMS  16u
#define CT_NEGOTIATE_FIELDS  32u
#define CT_NEGOTIATE_HEADERS 128u
#define CT_NEGOTIATE_PARTS   128u

typedef enum {
    CT_STATS_JSON, CT_STATS_PROMETHEUS, CT_STATS_OPENMETRICS,
    CT_STATS_INVALID_QUERY
} ct_stats_format_t;

/* Name-escaping schemes an OpenMetrics Accept range may request. */
enum {
    CT_ESCAPING_NONE, CT_ESCAPING_ALLOW_UTF_8, CT_ESCAPING_UNDERSCORES,
    CT_ESCAPING_VALUES
};

typedef enum {
    CT_NEGOTIATE_OK, CT_NEGOTIATE_QUERY_INVALID, CT_NEGOTIATE_QUERY_LIMIT,
    CT_NEGOTIATE_ACCEPT_INVALID, CT_NEGOTIATE_ACCEPT_LIMIT
} ct_negotiate_reason_t;

/* One caller owns this state from init through finalization; no shared data.
 * Query failure and explicit selection are terminal: never inspect headers.
 * Otherwise each list part and header must be reported, including unrelated
 * headers and empty Accept fields. A zero return stops adapter traversal.
 * Scores are tentative until finalization: any later failure discards them.
 * Failures are sticky; calls after failure do no work. Finalization is pure.
 * Input is borrowed only for the duration of a call; nothing is retained.
 * No allocations, copies, locks, request-sized arrays or NUL scans are needed.
 */
typedef struct {
    ct_stats_format_t       query;
    ct_negotiate_reason_t   reason;
    unsigned               explicit_format;
    unsigned               om_q, text_q, json_q;
    /* Escaping scheme (CT_ESCAPING_*) of the OpenMetrics range that set om_q. */
    unsigned               om_esc;
    /* Matching-range specificity plus one per format; zero means unseen. */
    unsigned               om_s, text_s, json_s;
    size_t                 bytes;
    unsigned               members, fields, headers, parts;
} ct_stats_negotiate_t;

static unsigned char
ct_negotiate_lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char) (c + ('a' - 'A')) : c;
}

/* Literal lengths are supplied by the caller; no request-input strlen. */
static int
ct_negotiate_equal(const unsigned char *s, size_t n, const char *lit,
    size_t len, int fold)
{
    size_t i;
    if (n != len) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if ((fold ? ct_negotiate_lower(s[i]) : s[i])
            != (unsigned char) lit[i])
        {
            return 0;
        }
    }
    return 1;
}

/* Compares a parameter value; a quoted value is compared after removing its
 * quoted-pair backslashes (RFC 9110 5.6.4). The scanner guarantees that a
 * backslash inside the value is followed by its escaped byte. */
static int
ct_negotiate_value(const unsigned char *s, size_t n, unsigned quoted,
    const char *lit, size_t len, int fold)
{
    size_t i, j;
    if (!quoted) {
        return ct_negotiate_equal(s, n, lit, len, fold);
    }
    for (i = 0, j = 0; i < n; i++, j++) {
        if (s[i] == '\\') {
            i++;
        }
        if (j == len || (fold ? ct_negotiate_lower(s[i]) : s[i])
                        != (unsigned char) lit[j])
        {
            return 0;
        }
    }
    return j == len;
}

/* RFC 9110 12.5.1: the most specific matching range sets the weight; equally
 * specific matching ranges keep the highest weight. */
static void
ct_negotiate_score(unsigned *score, unsigned *spec, unsigned q, unsigned s)
{
    if (s + 1 > *spec) {
        *spec = s + 1;
        *score = q;
    } else if (s + 1 == *spec && q > *score) {
        *score = q;
    }
}

static int
ct_negotiate_token(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
           || (c >= 'a' && c <= 'z') || c == '!' || c == '#'
           || c == '$' || c == '%' || c == '&' || c == '\''
           || c == '*' || c == '+' || c == '-' || c == '.'
           || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

static void
ct_negotiate_space(const unsigned char *s, size_t n, size_t *i)
{
    while (*i < n && (s[*i] == ' ' || s[*i] == '\t')) {
        (*i)++;
    }
}

static int
ct_negotiate_quality(const unsigned char *s, size_t n)
{
    size_t i;
    int q, scale;
    if (n == 0 || (s[0] != '0' && s[0] != '1')) {
        return -1;
    }
    q = (s[0] - '0') * 1000;
    if (n == 1) {
        return q;
    }
    if (n > 5 || s[1] != '.') {
        return -1;
    }
    for (i = 2, scale = 100; i < n; i++, scale /= 10) {
        if (s[i] < '0' || s[i] > '9' || (s[0] == '1' && s[i] != '0')) {
            return -1;
        }
        q += (s[i] - '0') * scale;
    }
    return q;
}

static void
ct_stats_negotiate_init(ct_stats_negotiate_t *st,
    const unsigned char *query, size_t n)
{
    size_t i, start, name, value, end;
    unsigned seen;
    *st = (ct_stats_negotiate_t) {0};
    if (n > CT_NEGOTIATE_BYTES) {
        st->query = CT_STATS_INVALID_QUERY;
        st->reason = CT_NEGOTIATE_QUERY_LIMIT;
        return;
    }
    if (n != 0 && query == NULL) {
        st->query = CT_STATS_INVALID_QUERY;
        st->reason = CT_NEGOTIATE_QUERY_INVALID;
        return;
    }
    seen = 0;
    for (i = 0; i < n; ) {
        start = i;
        while (i < n && query[i] != '&') {
            i++;
        }
        end = i;
        if (i < n) {
            i++;
        }
        name = start;
        while (name < end && query[name] != '=') {
            name++;
        }
        /* Key case folds like ngx_http_arg(); values stay case-sensitive. */
        if (!ct_negotiate_equal(query + start, name - start, "format", 6, 1)) {
            continue;
        }
        if (seen++) {
            st->query = CT_STATS_INVALID_QUERY;
            st->reason = CT_NEGOTIATE_QUERY_INVALID;
        }
        value = name < end ? name + 1 : end;
        if (ct_negotiate_equal(query + value, end - value, "json", 4, 0)) {
            if (st->reason == CT_NEGOTIATE_OK) {
                st->query = CT_STATS_JSON;
            }
        } else if (ct_negotiate_equal(query + value, end - value,
                                     "prometheus", 10, 0))
        {
            if (st->reason == CT_NEGOTIATE_OK) {
                st->query = CT_STATS_PROMETHEUS;
            }
        } else {
            st->query = CT_STATS_INVALID_QUERY;
            st->reason = CT_NEGOTIATE_QUERY_INVALID;
        }
    }
    st->explicit_format = seen != 0;
}

static int
ct_negotiate_active(const ct_stats_negotiate_t *st)
{
    return !st->explicit_format && st->reason == CT_NEGOTIATE_OK;
}

/* Report every list part before touching its headers, even an empty part. */
static int
ct_stats_negotiate_part(ct_stats_negotiate_t *st)
{
    if (!ct_negotiate_active(st)) {
        return 0;
    }
    if (st->parts == CT_NEGOTIATE_PARTS) {
        st->reason = CT_NEGOTIATE_ACCEPT_LIMIT;
        return 0;
    }
    st->parts++;
    return 1;
}

/* Internal Accept parser. All indices are bounded by the admitted byte total. */
static int
ct_negotiate_accept(ct_stats_negotiate_t *st,
    const unsigned char *s, size_t n)
{
    size_t i, start, type, name, name_len, value, value_len;
    unsigned params, seen_q, quoted, spec, esc;
    int q, supported, om, text, json;
    if (n == 0) {
        return 1;
    }
    i = 0;
    for ( ;; ) {
        /* RFC 9110 5.6.1.2: skip empty list elements. They are not members;
         * the admitted byte total bounds this scan. */
        ct_negotiate_space(s, n, &i);
        while (i < n && s[i] == ',') {
            i++;
            ct_negotiate_space(s, n, &i);
        }
        if (i == n) {
            return 1;
        }
        if (st->members == CT_NEGOTIATE_MEMBERS) {
            st->reason = CT_NEGOTIATE_ACCEPT_LIMIT;
            return 0;
        }
        st->members++;
        start = i;
        while (i < n && ct_negotiate_token(s[i])) {
            i++;
        }
        if (i == start || i == n || s[i++] != '/') {
            return 0;
        }
        type = i;
        while (i < n && ct_negotiate_token(s[i])) {
            i++;
        }
        if (i == type) {
            return 0;
        }
        om = ct_negotiate_equal(s + start, i - start,
                               "application/openmetrics-text", 28, 1);
        text = ct_negotiate_equal(s + start, i - start, "text/plain", 10, 1);
        json = ct_negotiate_equal(s + start, i - start,
                                  "application/json", 16, 1);
        q = 1000;
        seen_q = params = spec = esc = 0;
        supported = 1;
        ct_negotiate_space(s, n, &i);
        while (i < n && s[i] == ';') {
            if (params == CT_NEGOTIATE_PARAMS) {
                st->reason = CT_NEGOTIATE_ACCEPT_LIMIT;
                return 0;
            }
            params++;
            i++;
            ct_negotiate_space(s, n, &i);
            name = i;
            while (i < n && ct_negotiate_token(s[i])) {
                i++;
            }
            name_len = i - name;
            ct_negotiate_space(s, n, &i);
            if (name_len == 0 || i == n || s[i++] != '=') {
                return 0;
            }
            ct_negotiate_space(s, n, &i);
            quoted = i < n && s[i] == '"';
            if (quoted) {
                i++;
            }
            value = i;
            if (quoted) {
                while (i < n && s[i] != '"') {
                    if (s[i] == '\\') {
                        i++;
                        if (i == n) {
                            return 0;
                        }
                    }
                    /* RFC 9110 5.6.4: qdtext and quoted-pair allow HTAB,
                     * never another control byte or DEL. */
                    if ((s[i] < 0x20 && s[i] != '\t') || s[i] == 0x7f) {
                        return 0;
                    }
                    i++;
                }
                if (i == n) {
                    return 0;
                }
                value_len = i++ - value;
            } else {
                while (i < n && ct_negotiate_token(s[i])) {
                    i++;
                }
                value_len = i - value;
                if (value_len == 0) {
                    return 0;
                }
            }
            if (ct_negotiate_equal(s + name, name_len, "q", 1, 1)) {
                if (seen_q || quoted
                    || (q = ct_negotiate_quality(s + value, value_len)) < 0)
                {
                    return 0;
                }
                seen_q = 1;
            } else if (!seen_q) {
                spec++;
                if (ct_negotiate_equal(s + name, name_len, "version", 7, 1)) {
                    supported &= (om && ct_negotiate_value(s + value,
                                          value_len, quoted, "1.0.0", 5, 0))
                                 || (text && ct_negotiate_value(s + value,
                                          value_len, quoted, "0.0.4", 5, 0));
                } else if (ct_negotiate_equal(s + name, name_len,
                                             "charset", 7, 1))
                {
                    supported &= ct_negotiate_value(s + value, value_len,
                                                    quoted, "utf-8", 5, 1);
                } else if (ct_negotiate_equal(s + name, name_len,
                                             "escaping", 8, 1))
                {
                    /* Prometheus name escaping. Every exposed name is a legacy
                     * metric name, so these schemes leave the body unchanged;
                     * "dots" also doubles underscores and is not offered. */
                    unsigned scheme = CT_ESCAPING_NONE;

                    if (om && ct_negotiate_value(s + value, value_len, quoted,
                                                 "allow-utf-8", 11, 0))
                    {
                        scheme = CT_ESCAPING_ALLOW_UTF_8;
                    } else if (om && ct_negotiate_value(s + value, value_len,
                                                 quoted, "underscores", 11, 0))
                    {
                        scheme = CT_ESCAPING_UNDERSCORES;
                    } else if (om && ct_negotiate_value(s + value, value_len,
                                                 quoted, "values", 6, 0))
                    {
                        scheme = CT_ESCAPING_VALUES;
                    }
                    /* Repeated parameters must all hold: two different
                     * schemes in one range cannot both be satisfied. */
                    supported &= scheme != CT_ESCAPING_NONE
                                 && (esc == CT_ESCAPING_NONE || esc == scheme);
                    esc = scheme;
                } else {
                    supported = 0;
                }
            }
            ct_negotiate_space(s, n, &i);
        }
        if (supported && om) {
            /* Same winner rule as ct_negotiate_score: the echoed scheme is
             * the one of the range that set the OpenMetrics weight. */
            if (spec + 1 > st->om_s
                || (spec + 1 == st->om_s && (unsigned) q > st->om_q))
            {
                st->om_esc = esc;
            }
            ct_negotiate_score(&st->om_q, &st->om_s, (unsigned) q, spec);
        }
        if (supported && text) {
            ct_negotiate_score(&st->text_q, &st->text_s, (unsigned) q, spec);
        }
        if (supported && json) {
            ct_negotiate_score(&st->json_q, &st->json_s, (unsigned) q, spec);
        }
        if (i == n) {
            return 1;
        }
        if (s[i++] != ',') {
            return 0;
        }
    }
}

/* Report each header once. Only six key bytes are inspected for Accept;
 * the caller need not lower-case or copy keys. Values are never retained. */
static int
ct_stats_negotiate_header(ct_stats_negotiate_t *st,
    const unsigned char *key, size_t key_len,
    const unsigned char *value, size_t n)
{
    if (!ct_negotiate_active(st)) {
        return 0;
    }
    if (st->headers == CT_NEGOTIATE_HEADERS) {
        st->reason = CT_NEGOTIATE_ACCEPT_LIMIT;
        return 0;
    }
    st->headers++;
    if (key_len != 6) {
        return 1;
    }
    if (key == NULL) {
        st->reason = CT_NEGOTIATE_ACCEPT_INVALID;
        return 0;
    }
    if (!ct_negotiate_equal(key, key_len, "accept", 6, 1)) {
        return 1;
    }
    if (st->fields == CT_NEGOTIATE_FIELDS || n > CT_NEGOTIATE_BYTES - st->bytes) {
        st->reason = CT_NEGOTIATE_ACCEPT_LIMIT;
        return 0;
    }
    st->fields++;
    st->bytes += n;
    if ((n != 0 && value == NULL) || !ct_negotiate_accept(st, value, n)) {
        if (st->reason == CT_NEGOTIATE_OK) {
            st->reason = CT_NEGOTIATE_ACCEPT_INVALID;
        }
        return 0;
    }
    return 1;
}

static ct_stats_format_t
ct_stats_negotiate_final(const ct_stats_negotiate_t *st)
{
    if (st->query == CT_STATS_INVALID_QUERY || st->explicit_format) {
        return st->query;
    }
    if (st->reason != CT_NEGOTIATE_OK) {
        return CT_STATS_JSON;
    }
    /* JSON is the legacy default: a client that names it keeps it on ties. */
    if (st->json_q > 0 && st->json_q >= st->om_q && st->json_q >= st->text_q) {
        return CT_STATS_JSON;
    }
    if (st->om_q > 0 && st->om_q >= st->text_q) {
        return CT_STATS_OPENMETRICS;
    }
    return st->text_q > 0 ? CT_STATS_PROMETHEUS : CT_STATS_JSON;
}

/* Escaping scheme to echo in the OpenMetrics Content-Type: only when the
 * Accept negotiation (not an explicit ?format=) selected OpenMetrics. */
static unsigned
ct_stats_negotiate_escaping(const ct_stats_negotiate_t *st,
    ct_stats_format_t format)
{
    if (format != CT_STATS_OPENMETRICS || st->explicit_format
        || st->reason != CT_NEGOTIATE_OK)
    {
        return CT_ESCAPING_NONE;
    }
    return st->om_esc;
}

#endif /* NGX_HTTP_CACHE_TURBO_NEGOTIATE_H */
