/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef NGX_HTTP_CACHE_TURBO_L2_BACKOFF_H
#define NGX_HTTP_CACHE_TURBO_L2_BACKOFF_H

/* Each driver owns its table per worker. The peer key is the sockaddr bytes
 * and length, independent of the protocol profile. Clearing or expiring a
 * deadline leaves its slot assigned to that peer. */
#define NGX_HTTP_CACHE_TURBO_L2_BACKOFF_MAX_PEERS  16

typedef struct {
    ngx_uint_t       used;
    socklen_t        socklen;
    ngx_sockaddr_t   sockaddr;
    ngx_msec_t       until;    /* ngx_current_msec deadline; 0 = not armed */
} ngx_http_cache_turbo_l2_backoff_slot_t;

typedef struct {
    ngx_uint_t  nslots;
    ngx_http_cache_turbo_l2_backoff_slot_t
                slots[NGX_HTTP_CACHE_TURBO_L2_BACKOFF_MAX_PEERS];
} ngx_http_cache_turbo_l2_backoff_t;


static ngx_inline ngx_http_cache_turbo_l2_backoff_slot_t *
ngx_http_cache_turbo_l2_backoff_find(ngx_http_cache_turbo_l2_backoff_t *table,
    ngx_addr_t *addr, ngx_uint_t create)
{
    ngx_uint_t                              i;
    ngx_http_cache_turbo_l2_backoff_slot_t  *s;

    for (i = 0; i < table->nslots; i++) {
        s = &table->slots[i];
        if (s->used
            && s->socklen == addr->socklen
            && ngx_memcmp(&s->sockaddr, addr->sockaddr, addr->socklen) == 0)
        {
            return s;
        }
    }

    /* Leave existing peers intact when the table is full. */
    if (!create || table->nslots == NGX_HTTP_CACHE_TURBO_L2_BACKOFF_MAX_PEERS) {
        return NULL;
    }

    s = &table->slots[table->nslots++];
    ngx_memzero(s, sizeof(*s));
    s->used = 1;
    s->socklen = addr->socklen;
    ngx_memcpy(&s->sockaddr, addr->sockaddr, addr->socklen);

    return s;
}


/* Is addr currently inside its backoff window? backoff_ms == 0 means the
 * feature is disabled for this location -- never back off, regardless of
 * this worker's failure history against addr. */
static ngx_inline ngx_uint_t
ngx_http_cache_turbo_l2_backoff_active(ngx_http_cache_turbo_l2_backoff_t *table,
    ngx_addr_t *addr, ngx_msec_t backoff_ms)
{
    ngx_http_cache_turbo_l2_backoff_slot_t  *s;

    if (backoff_ms == 0) {
        return 0;
    }

    s = ngx_http_cache_turbo_l2_backoff_find(table, addr, 0);
    if (s == NULL || s->until == 0) {
        return 0;
    }

    if ((ngx_msec_int_t) (s->until - ngx_current_msec) > 0) {
        return 1;
    }

    s->until = 0;
    return 0;
}


static ngx_inline void
ngx_http_cache_turbo_l2_backoff_arm(ngx_http_cache_turbo_l2_backoff_t *table,
    ngx_addr_t *addr, ngx_msec_t backoff_ms)
{
    ngx_http_cache_turbo_l2_backoff_slot_t  *s;

    if (backoff_ms == 0) {
        return;
    }

    s = ngx_http_cache_turbo_l2_backoff_find(table, addr, 1);
    if (s == NULL) {
        return;
    }

    s->until = ngx_current_msec + backoff_ms;
}


static ngx_inline void
ngx_http_cache_turbo_l2_backoff_clear(ngx_http_cache_turbo_l2_backoff_t *table,
    ngx_addr_t *addr)
{
    ngx_http_cache_turbo_l2_backoff_slot_t  *s;

    s = ngx_http_cache_turbo_l2_backoff_find(table, addr, 0);
    if (s != NULL) {
        s->until = 0;
    }
}

#endif
