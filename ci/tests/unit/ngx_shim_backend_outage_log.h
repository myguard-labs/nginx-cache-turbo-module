/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Minimal nginx surface for the CT-STATS-REACHABILITY-LOG unit test. The
 * driver (test_backend_outage_log.py) appends the production typedefs and
 * the complete reach_* / vhost_reach bodies sliced from src/ verbatim.
 *
 * Seams:
 *  - ngx_atomic_cmp_set() is a real sequentially consistent CAS. Before the
 *    CAS it runs a one-shot `shim_race` hook, so a test can run another
 *    "worker" between a transition's load and its CAS (a deterministic
 *    interleaving, not a timing race).
 *  - ngx_log_error() renders the record with nginx's %V / %s / %ui subset
 *    (anything else aborts) into shim_records[] for exact-string checks.
 */
#ifndef NGX_SHIM_BACKEND_OUTAGE_LOG_H
#define NGX_SHIM_BACKEND_OUTAGE_LOG_H

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned char       u_char;
/* Model the shipped 64-bit layouts even in the 32-bit unit lane. */
typedef int64_t             ngx_int_t;
typedef uint64_t            ngx_uint_t;
typedef uint64_t            ngx_msec_t;
typedef int64_t             ngx_msec_int_t;
typedef uint64_t            ngx_atomic_uint_t;
typedef volatile ngx_atomic_uint_t  ngx_atomic_t;

typedef struct {
    size_t      len;
    u_char     *data;
} ngx_str_t;

#define ngx_string(value)  { sizeof(value) - 1, (u_char *) value }
#define NGX_MAX_ERROR_STR  2048

/* Model the native escape API, including its length-only pass. */
static uintptr_t
ngx_escape_json(u_char *dst, u_char *src, size_t size)
{
    static const char  hex[] = "0123456789ABCDEF";
    size_t             original = size;
    size_t             n = 0;

    while (size != 0) {
        u_char       ch = *src++;
        const char  *controls = "\n\r\t\b\f";
        const char  *mapped = "nrtbf";
        const char  *match = ch != 0 ? strchr(controls, ch) : NULL;
        u_char       escaped[6] = { ch };
        size_t       len = 1;

        if (ch == '"' || ch == '\\' || match != NULL) {
            escaped[0] = '\\';
            escaped[1] = match != NULL ? (u_char) mapped[match - controls] : ch;
            len = 2;
        } else if (ch < 32) {
            memcpy(escaped, "\\u00", 4);
            escaped[4] = (u_char) hex[ch >> 4];
            escaped[5] = (u_char) hex[ch & 15];
            len = 6;
        }
        if (dst != NULL) {
            memcpy(dst + n, escaped, len);
        }
        n += len;
        size--;
    }
    return dst == NULL ? (uintptr_t) (n - original) : (uintptr_t) (dst + n);
}

typedef struct {
    int         unused;
} ngx_log_t;

typedef struct {
    ngx_log_t  *log;
} ngx_cycle_t;

typedef struct {
    struct {
        ngx_str_t  name;
    } shm;
} ngx_shm_zone_t;

/* Only the fields vhost_reach() reads, plus redis_host: the endpoint a
 * redaction mutation would leak into a record. */
typedef struct {
    ngx_shm_zone_t  *shm_zone;
    ngx_msec_t       backend_log_interval;
    ngx_str_t        redis_host;
} ngx_http_cache_turbo_loc_conf_t;

#define NGX_OK           0
#define NGX_ERROR       -1
#define NGX_AGAIN       -2
#define NGX_LOG_EMERG    1
#define NGX_LOG_ALERT    2
#define NGX_LOG_ERR      4
#define NGX_LOG_NOTICE   6

static ngx_log_t     shim_log;
static ngx_cycle_t   shim_cycle = { &shim_log };
static ngx_cycle_t  *ngx_cycle = &shim_cycle;
static __thread ngx_msec_t  ngx_current_msec;
static __thread ngx_msec_t  shim_fresh_msec;
static __thread int         shim_has_fresh_msec;

static inline ngx_msec_t
ngx_http_cache_turbo_reach_now(void)
{
    return shim_has_fresh_msec ? shim_fresh_msec : ngx_current_msec;
}

static __thread void  (*shim_race)(void);
static __thread void  (*shim_after_cas)(void);
static __thread void  (*shim_before_log)(void);
static __thread void  (*shim_before_writer)(void);
static __thread void  (*shim_before_backpressure)(void);
static __thread unsigned  shim_writer_locks;
static __thread pthread_mutex_t  *shim_target_writer;
static __thread ngx_atomic_t  *shim_outage_word;

static int
shim_writer_lock(pthread_mutex_t *mutex)
{
    void  (*hook)(void) = shim_before_writer;

    if (hook != NULL) {
        shim_before_writer = NULL;
        shim_target_writer = mutex;
        hook();
    }

    shim_writer_locks++;
    return pthread_mutex_lock(mutex);
}

#define pthread_mutex_lock  shim_writer_lock

static void
ngx_msleep(ngx_msec_t ms)
{
    struct timespec  delay = { ms / 1000, (ms % 1000) * 1000000 };
    void  (*hook)(void) = shim_before_backpressure;

    if (hook != NULL) {
        shim_before_backpressure = NULL;
        hook();
    }

    (void) nanosleep(&delay, NULL);
}

static ngx_atomic_uint_t
ngx_atomic_cmp_set(ngx_atomic_t *lock, ngx_atomic_uint_t old,
    ngx_atomic_uint_t set)
{
    ngx_atomic_uint_t  changed;
    void  (*hook)(void) = shim_race;

    if (lock == shim_outage_word && hook != NULL) {
        shim_race = NULL;
        hook();
    }

    changed = __atomic_compare_exchange_n(lock, &old, set, 0, __ATOMIC_SEQ_CST,
                                          __ATOMIC_SEQ_CST);
    if (lock == shim_outage_word && changed && shim_after_cas != NULL) {
        hook = shim_after_cas;
        shim_after_cas = NULL;
        hook();
    }
    return changed;
}

#define SHIM_RECORDS  64
#define SHIM_RECORD   NGX_MAX_ERROR_STR

static struct {
    ngx_uint_t  level;
    char        text[SHIM_RECORD];
} shim_records[SHIM_RECORDS];
static ngx_uint_t  shim_nrecords;

static void
shim_put(char *out, size_t *n, const char *s, size_t len)
{
    if (*n + len >= SHIM_RECORD) {
        abort();
    }
    memcpy(out + *n, s, len);
    *n += len;
    out[*n] = '\0';
}

static void
ngx_log_error(ngx_uint_t level, ngx_log_t *log, int err, const char *fmt, ...)
{
    va_list     ap;
    size_t      n = 0;
    char        num[32], *out;
    ngx_str_t  *v;
    const char *s;

    if (shim_before_log != NULL) {
        void  (*hook)(void) = shim_before_log;

        shim_before_log = NULL;
        hook();
    }

    if (log != &shim_log || err != 0 || shim_nrecords == SHIM_RECORDS) {
        abort();
    }

    out = shim_records[shim_nrecords].text;
    shim_records[shim_nrecords].level = level;
    out[0] = '\0';

    va_start(ap, fmt);
    for (s = fmt; *s; s++) {
        if (*s != '%') {
            shim_put(out, &n, s, 1);
            continue;
        }
        s++;
        if (*s == 'V') {
            v = va_arg(ap, ngx_str_t *);
            shim_put(out, &n, (const char *) v->data, v->len);
        } else if (*s == 's') {
            const char *c = va_arg(ap, const char *);
            shim_put(out, &n, c, strlen(c));
        } else if (s[0] == 'u' && s[1] == 'i') {
            s++;
            snprintf(num, sizeof(num), "%" PRIu64, va_arg(ap, ngx_uint_t));
            shim_put(out, &n, num, strlen(num));
        } else {
            abort();
        }
    }
    va_end(ap);

    shim_nrecords++;
}

#endif /* NGX_SHIM_BACKEND_OUTAGE_LOG_H */
