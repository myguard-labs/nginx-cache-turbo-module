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

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char       u_char;
typedef intptr_t            ngx_int_t;
typedef uintptr_t           ngx_uint_t;
typedef uintptr_t           ngx_msec_t;
typedef intptr_t            ngx_msec_int_t;
typedef uintptr_t           ngx_atomic_uint_t;
typedef volatile ngx_atomic_uint_t  ngx_atomic_t;

typedef struct {
    size_t      len;
    u_char     *data;
} ngx_str_t;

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

#define NGX_LOG_ERR     4
#define NGX_LOG_NOTICE  6

static ngx_log_t     shim_log;
static ngx_cycle_t   shim_cycle = { &shim_log };
static ngx_cycle_t  *ngx_cycle = &shim_cycle;
static ngx_msec_t    ngx_current_msec;

static void        (*shim_race)(void);

static ngx_atomic_uint_t
ngx_atomic_cmp_set(ngx_atomic_t *lock, ngx_atomic_uint_t old,
    ngx_atomic_uint_t set)
{
    void  (*hook)(void) = shim_race;

    if (hook != NULL) {
        shim_race = NULL;
        hook();
    }

    return __atomic_compare_exchange_n(lock, &old, set, 0, __ATOMIC_SEQ_CST,
                                       __ATOMIC_SEQ_CST);
}

#define SHIM_RECORDS  64
#define SHIM_RECORD   512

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
            snprintf(num, sizeof(num), "%lu",
                     (unsigned long) va_arg(ap, ngx_uint_t));
            shim_put(out, &n, num, strlen(num));
        } else {
            abort();
        }
    }
    va_end(ap);

    shim_nrecords++;
}

#endif /* NGX_SHIM_BACKEND_OUTAGE_LOG_H */
