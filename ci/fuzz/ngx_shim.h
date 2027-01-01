/*
 * Minimal nginx surface for fuzzing the cache-turbo RESP reply parsers
 * (ngx_http_cache_turbo_redis_parse / _parse_scan).
 *
 * Those three functions read attacker-influenceable bytes — a Redis reply
 * from a shared, possibly-compromised or buggy L2 — out of op->rbuf doing
 * length-line + bulk-string pointer arithmetic against op->rbuf + op->rlen.
 * That is exactly the OOB-read / integer-handling bug class coverage-guided
 * fuzzing catches and the Perl/python runtime suite misses.
 *
 * Everything here is the *faithful* nginx surface the parsers touch, copied
 * verbatim from the nginx tree (ngx_atoi, ngx_strlchr) or reduced to the
 * exact fields/semantics the sliced parser bodies use (the op struct, the
 * pool allocator). The parser bodies themselves are NOT copied — they are
 * sliced from the shipped src/ngx_http_cache_turbo_redis.c at build time by
 * extract_parser.sh into generated_parser.inc, so the fuzzer always exercises
 * production code with no drift.
 */

#ifndef NGX_CACHE_TURBO_FUZZ_SHIM_H
#define NGX_CACHE_TURBO_FUZZ_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* --- core types (nginx ngx_config.h) --- */
typedef intptr_t   ngx_int_t;
typedef uintptr_t  ngx_uint_t;
typedef unsigned char u_char;

/* nginx ngx_string.h: { len; data; } — order is load-bearing for nothing the
 * parser does, but matched to upstream anyway. */
typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

/* Specialized shims import these common types, then supply their own reduced
 * loc-conf shapes for the unrelated production fields they exercise. */
typedef struct ngx_http_cache_turbo_loc_conf_s
    ngx_http_cache_turbo_loc_conf_t;

#if !defined(NGX_CACHE_TURBO_FUZZ_SHIM_AUTO_H) \
    && !defined(NGX_CACHE_TURBO_FUZZ_SHIM_BLOB_H)
struct ngx_http_cache_turbo_loc_conf_s {
    size_t  max_size;
};
#endif

/* nginx ngx_string.h verbatim: both are plain brace-initializer macros
 * (compile-time constants, no function call), safe in static/const array
 * initializers exactly as in the real headers. */
#define ngx_string(str)     { sizeof(str) - 1, (u_char *) str }
#define ngx_null_string     { 0, NULL }

/* nginx ngx_buf.h / ngx_times.h: the readers only move ngx_buf_t pointers
 * (op->send = op->command) and pass op->timeout to the timer shim. */
typedef struct ngx_buf_s  ngx_buf_t;
typedef ngx_uint_t        ngx_msec_t;

/* --- core constants (nginx ngx_core.h / ngx_config.h) --- */
#define NGX_OK            0
#define NGX_ERROR        -1
#define NGX_AGAIN        -2
#define NGX_DONE         -4
#define NGX_DECLINED     -5

#if (UINTPTR_MAX > 0xffffffffUL)
#define NGX_MAX_INT_T_VALUE  9223372036854775807LL
#else
#define NGX_MAX_INT_T_VALUE  2147483647
#endif
#define NGX_MAX_SIZE_T_VALUE  ((size_t) -1)
#define NGX_INT_T_LEN         20

#define CR  (u_char) '\r'
#define LF  (u_char) '\n'

/* The two reply-size guards the parsers enforce. Kept in sync with the
 * #define ... lines in src/ngx_http_cache_turbo_redis.c — the build-time
 * grep_defines step (extract_parser.sh) FAILS if the shipped values change,
 * so these can never silently drift. */
#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_VALUE    (64 * 1024 * 1024)
#define NGX_HTTP_CACHE_TURBO_REDIS_GET_FRAMING_MAX  (NGX_INT_T_LEN + 5)
/* GET-WRONG-KEY: the L2 key-binding envelope rides on top of every GET
 * payload cap. Mirrors src/ngx_http_cache_turbo_internal.h (drift-checked by
 * extract_parser.sh). */
#define NGX_HTTP_CACHE_TURBO_L2ENV_MAGIC_LEN  4
#define NGX_HTTP_CACHE_TURBO_L2ENV_LEN        36  /* MAGIC_LEN + 32 */
#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_REPLY  \
    (NGX_HTTP_CACHE_TURBO_REDIS_MAX_VALUE \
     + NGX_HTTP_CACHE_TURBO_L2ENV_LEN \
     + NGX_HTTP_CACHE_TURBO_REDIS_GET_FRAMING_MAX)
#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY  (128 * 1024)
#define NGX_HTTP_CACHE_TURBO_REDIS_CURSOR_MAX  20
#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_MEMBERS  (1024 * 1024)

/* Recursion bound for the _frame() pre-framer. Same drift guard as above: the
 * fuzzer must hit the SHIPPED depth limit, since the depth check is the only
 * thing standing between a nested `*1` chain and stack exhaustion. */
#define NGX_HTTP_CACHE_TURBO_REDIS_FRAME_MAX_DEPTH  8

/* CT-STATS-VHOST-BACKEND: the L2 failure reason enum and first-wins setter,
 * mirrored VERBATIM from src/ngx_http_cache_turbo_internal.h (the sliced
 * readers tag op->reason). Drift-checked by extract_redis_readers.sh. */
enum {
    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE = 0,
    NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
    NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS,
    NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF,
    NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
};
#define ngx_http_cache_turbo_l2_reason(op, why)                               \
    do {                                                                      \
        if ((op)->reason == 0) {                                              \
            (op)->reason = (why) & 7u;                                        \
        }                                                                     \
    } while (0)

/*
 * Pool shim. The parsers allocate one ngx_str_t[] per call via ngx_palloc.
 * We back each alloc with malloc and register it so the harness can free the
 * lot after every input (otherwise libFuzzer's leak check fires). A request
 * makes at most one array alloc per parser, so a tiny fixed registry suffices.
 */
#define NGX_FUZZ_POOL_MAX_ALLOCS  16

typedef struct {
    void    *allocs[NGX_FUZZ_POOL_MAX_ALLOCS];
    size_t   nallocs;
} ngx_pool_t;

static void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    if (pool->nallocs >= NGX_FUZZ_POOL_MAX_ALLOCS) {
        return NULL;                   /* parser handles NULL -> NGX_DECLINED */
    }
    /* malloc is at least max_align_t aligned, satisfying ngx_str_t alignment
     * (the parsers deliberately use ngx_palloc, not byte-aligned ngx_pnalloc). */
    p = malloc(size ? size : 1);
    if (p == NULL) {
        return NULL;
    }
    pool->allocs[pool->nallocs++] = p;
    return p;
}

/* Not used by the sliced parsers (they only ngx_palloc), provided for surface
 * completeness so the .inc compiles even if a future slice pulls in a pnalloc
 * caller. Byte-aligned like upstream. */
static __attribute__((unused)) void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return ngx_palloc(pool, size);
}

static void
ngx_fuzz_pool_reset(ngx_pool_t *pool)
{
    size_t  i;

    for (i = 0; i < pool->nallocs; i++) {
        free(pool->allocs[i]);
    }
    pool->nallocs = 0;
}

/*
 * The op struct, reduced to exactly the four fields the parser bodies read:
 * the accumulated reply buffer (rbuf), how many bytes are in it (rlen), the
 * pool the members array is allocated from, and `rpool` -- the per-page pool
 * parse_scan allocates its keys array from, so a multi-page SCAN walk can drop
 * the previous page's memory. The shipped struct has many more fields
 * (connection, events, callbacks); the parsers touch none of them.
 *
 * This struct is a COPY of a shipped contract: extract_parser.sh slices the
 * parser bodies verbatim, so a field added to the shipped struct and read by a
 * parser must be added here too or the harness stops compiling.
 */
typedef struct {
    u_char     *rbuf;
    size_t      rlen;
    ngx_pool_t *pool;
    ngx_pool_t *rpool;
    ngx_http_cache_turbo_loc_conf_t *clcf;
    /* op-specific wire-reply ceiling: frame_scan() refuses a bulk that would
     * end past it (CT-REDIS-LEN-OVER-MAX-WAIT); 0 = unset. */
    size_t      reply_max;

    /* S231-L2-FRAMEQUAD resume state for _frame_scan(). See the shipped op
     * struct in src/ngx_http_cache_turbo_redis.c for the field contract. */
    size_t      frame_off;
    ngx_uint_t  frame_remain[NGX_HTTP_CACHE_TURBO_REDIS_FRAME_MAX_DEPTH];
    ngx_uint_t  frame_depth;
    ngx_uint_t  frame_top;

    /* AUTH/SELECT preamble and lock (SET NX PX) reply readers
     * (read_preamble / read_lock / read_drain, sliced by
     * extract_redis_readers.sh). Same
     * field names and meaning as the shipped struct: the replies accumulate in
     * the fixed recv[] scratch (recv_len bytes), clean marks a framed reply,
     * unconnected arms the first-reply backoff clear, and the preamble path
     * swaps send from the preamble to the real command when it completes. */
    ngx_buf_t  *send;
    ngx_buf_t  *command;
    ngx_msec_t  timeout;
    ngx_uint_t  preamble_replies;
    /* Fire-and-forget reply drain (read_drain): how many replies it frames
     * before the connection may pool, whether one was a framed -ERR, and
     * whether only integer replies count as success (an awaited delete). */
    ngx_uint_t  expected_replies;
    unsigned    in_preamble:1;
    unsigned    clean:1;
    unsigned    unconnected:1;
    unsigned    drain_failed:1;
    unsigned    drain_integers:1, drain_set:1, drain_retire:1;
    unsigned    incomplete_reply:1;
    /* CT-STATS-VHOST-BACKEND: failure reason the sliced readers tag (3 bits,
     * as the shipped op). */
    unsigned    reason:3;
    u_char      recv[256];
    size_t      recv_len;
} ngx_http_cache_turbo_redis_op_t;

/* --- verbatim from nginx src/core/ngx_string.h --- */
#define ngx_strchr(s1, c)   strchr((const char *) s1, (int) c)

static inline u_char *
ngx_strlchr(u_char *p, u_char *last, u_char c)
{
    while (p < last) {

        if (*p == c) {
            return p;
        }

        p++;
    }

    return NULL;
}

/* --- verbatim from nginx src/core/ngx_string.c --- */
static ngx_int_t
ngx_atoi(u_char *line, size_t n)
{
    ngx_int_t  value, cutoff, cutlim;

    if (n == 0) {
        return NGX_ERROR;
    }

    cutoff = NGX_MAX_INT_T_VALUE / 10;
    cutlim = NGX_MAX_INT_T_VALUE % 10;

    for (value = 0; n--; line++) {
        if (*line < '0' || *line > '9') {
            return NGX_ERROR;
        }

        if (value >= cutoff && (value > cutoff || *line - '0' > cutlim)) {
            return NGX_ERROR;
        }

        value = value * 10 + (*line - '0');
    }

    return value;
}

#endif /* NGX_CACHE_TURBO_FUZZ_SHIM_H */
