/*
 * Cookie and argument names the way PHP reads them, against the production
 * matcher (sliced out of match.c by ci/fuzz/extract_cookie_args.sh).
 *
 * The expected names were measured with PHP 8.6 ($_COOKIE and $_GET).
 * "a[b" and friends: the module reads "[" both as the start of an array and
 * as "_", so more spellings match here than PHP alone would.
 */
#include <stdio.h>

#include "../../fuzz/ngx_shim_cookie_args.h"

/* the slice holds functions this driver does not call */
#pragma GCC diagnostic ignored "-Wunused-function"
#include "generated_cookie_names.inc"

static int  failures;

static void
check(int got, int want, const char *what, const char *sent, const char *key)
{
    if (got != want) {
        printf("FAIL %s: \"%s\" as \"%s\": got %d, want %d\n",
               what, sent, key, got, want);
        failures++;
    }
}

typedef struct {
    const char  *sent;
    const char  *key;
    int          match;
} name_case_t;

static const name_case_t  cookies[] = {
    { "a.b", "a_b", 1 }, { "a b", "a_b", 1 }, { "a[b", "a_b", 1 },
    { "a[b.c", "a_b_c", 1 }, { "a[b c[d", "a_b_c_d", 1 }, { "a[", "a_", 1 },
    { "a.", "a_", 1 }, { "a ", "a_", 1 }, { "a[b]", "a", 1 },
    { "a[b]c", "a", 1 }, { "a[b]c[d", "a", 1 }, { "a.b[c.d]", "a_b", 1 },
    { "a]b", "a]b", 1 }, { ".a", "_a", 1 }, { "my.cookie", "my_cookie", 1 },
    { "my_cookie", "my.cookie", 1 },
    { "a\t", "a_", 0 }, { "%61b", "ab", 0 }, { "a%2Eb", "a_b", 0 },
    { "a+b", "a_b", 0 }, { "a_bc", "a_b", 0 }, { "a", "a_b", 0 }
};

static const name_case_t  args[] = {
    { "a.b", "a_b", 1 }, { "a+b", "a_b", 1 }, { "a%20b", "a_b", 1 },
    { "a[b", "a_b", 1 }, { "a%5Bb", "a_b", 1 }, { "a%2Bb", "a+b", 1 },
    { "a%2Bb", "a_b", 0 }, { "+a", "a", 1 }, { "%20a", "a", 1 },
    { "%20%20+a", "a", 1 }, { "%09a", "a", 0 }, { "%0Aa", "a", 0 },
    { "+.a", "_a", 1 }, { "a[", "a_", 1 }, { "a%5B", "a_", 1 },
    { "a[b]", "a", 1 }, { "a%5Bb%5D", "a", 1 }, { "a[]", "a", 1 },
    { "a%00b", "a", 1 }, { "a%00", "a", 1 }, { "a[%00b", "a_", 1 },
    { "a%", "a%", 1 }, { "a%2", "a%2", 1 }, { "ab", "a", 0 }
};

/* One Cookie header, the key cookie asked for, the pairs it must yield. */
static const struct {
    const char  *header;
    const char  *key;
    const char  *want;          /* "name=value|..." */
} keys[] = {
    { "a_b=1; a.b=2", "a_b", "a_b=1|a.b=2|" },
    { "a.b=1; a_b=2", "a_b", "a.b=1|a_b=2|" },
    { "a=1; a=2", "a", "a=1|" },
    { "a=1; a[b]=2", "a", "a=1|a[b]=2|" },
    { "a =1", "a_", "a =1|" },
    { "x=1; a.b=2", "c", "" }
};

/* One rule of the login cookie automaton against one Cookie header. */
static const struct {
    const char  *needle;
    const char  *header;
    int          match;
} rules[] = {
    { "wordpress_logged_in_", "wordpress.logged_in_x=1", 1 },
    { "wordpress_logged_in_", "wordpress logged_in_x=1", 1 },
    { "wordpress_logged_in_", "_ga=1; wordpress[logged_in_x=1", 1 },
    { "wordpress_logged_in_", "wordpress.logged_in_[x]=1", 1 },
    { "sid=", "sid[x]=1", 1 },
    { "sid=", "sid.x=1", 0 },
    { "wordpress_logged_in_", "theme.mode=wordpress.logged_in_x", 0 },
    { "wordpress_logged_in_", "_ga=GA1.2.3; theme.mode=x", 0 }
};

/* The automaton for one needle, written the slow and obvious way. */
static ngx_http_cache_turbo_cookie_ac_node_t  nodes[64];

static void
build(ngx_http_cache_turbo_cookie_ac_t *ac, const char *needle)
{
    size_t  n = strlen(needle), s, c, k;
    char    t[65];

    memset(nodes, 0, sizeof(nodes));
    for (s = 0; s <= n; s++) {
        for (c = 0; c < 256; c++) {
            memcpy(t, needle, s);
            t[s] = (char) c;
            for (k = (s + 1 < n) ? s + 1 : n;
                 k > 0 && memcmp(needle, t + s + 1 - k, k) != 0; k--)
            {
                /* longest suffix of t that starts the needle */
            }
            nodes[s].next[c] = (ngx_int_t) k;
        }
        nodes[s].match = (s == n);
    }
    ac->nodes = nodes;
    ac->nnodes = n + 1;
    ac->cap = n + 1;
}

int
main(void)
{
    size_t                                i;
    ngx_pool_t                            pool;
    ngx_http_request_t                    r;
    ngx_http_cache_turbo_cookie_index_t   idx;
    ngx_http_cache_turbo_cookie_cursor_t  cur;
    ngx_http_cache_turbo_cookie_ac_t      ac;
    ngx_str_t                             name, got_name, got_val;
    u_char                               *p;
    char                                  out[128];
    size_t                                len;

    memset(&pool, 0, sizeof(pool));
    memset(&r, 0, sizeof(r));
    r.pool = &pool;

    for (i = 0; i < sizeof(cookies) / sizeof(cookies[0]); i++) {
        p = (u_char *) cookies[i].sent;
        check((int) ngx_http_cache_turbo_name_eq(p,
                  p + strlen(cookies[i].sent), cookies[i].key,
                  strlen(cookies[i].key), 0),
              cookies[i].match, "cookie", cookies[i].sent, cookies[i].key);
    }

    for (i = 0; i < sizeof(args) / sizeof(args[0]); i++) {
        p = (u_char *) args[i].sent;
        check((int) ngx_http_cache_turbo_qs_name_eq(p,
                  p + strlen(args[i].sent), args[i].key, strlen(args[i].key)),
              args[i].match, "argument", args[i].sent, args[i].key);
    }

    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        memset(&idx, 0, sizeof(idx));
        idx.pairs = idx.inline_pairs;
        idx.cap = sizeof(idx.inline_pairs) / sizeof(idx.inline_pairs[0]);
        if (ngx_http_cache_turbo_cookie_index_parse_one(&r, &idx,
                (u_char *) keys[i].header, strlen(keys[i].header)) != NGX_OK)
        {
            return 1;
        }

        memset(&cur, 0, sizeof(cur));
        name.data = (u_char *) keys[i].key;
        name.len = strlen(keys[i].key);
        len = 0;
        out[0] = '\0';

        while (ngx_http_cache_turbo_cookie_index_next(&idx, &name, &cur,
                                                      &got_name, &got_val))
        {
            len += (size_t) snprintf(out + len, sizeof(out) - len,
                                     "%.*s=%.*s|", (int) got_name.len,
                                     (char *) got_name.data,
                                     (int) got_val.len,
                                     (char *) got_val.data);
        }
        check(strcmp(out, keys[i].want) == 0, 1, "key cookie",
              keys[i].header, keys[i].key);
    }

    for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        build(&ac, rules[i].needle);
        p = (u_char *) rules[i].header;
        len = strlen(rules[i].header);
        check(ngx_http_cache_turbo_cookie_ac_scan_one(&ac, p, len)
              || ngx_http_cache_turbo_cookie_ac_scan_names(&ac, p, len),
              rules[i].match, "login rule", rules[i].header, rules[i].needle);
    }

    ngx_fuzz_pool_reset(&pool);

    if (failures) {
        printf("cookie names: %d failures\n", failures);
        return 1;
    }
    printf("cookie names: ok\n");
    return 0;
}
