/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal nginx types for exercising the production helper without I/O. */
typedef uintptr_t ngx_uint_t;
typedef uintptr_t ngx_msec_t;
typedef intptr_t ngx_msec_int_t;
typedef union {
    struct sockaddr sa;
    struct sockaddr_in sin;
    struct sockaddr_storage storage;
} ngx_sockaddr_t;
typedef struct {
    struct sockaddr *sockaddr;
    socklen_t socklen;
} ngx_addr_t;

static ngx_msec_t ngx_current_msec;

#define ngx_inline inline
#define ngx_memcmp memcmp
#define ngx_memcpy memcpy
#define ngx_memzero(p, n) memset(p, 0, n)

#include "../../../src/ngx_http_cache_turbo_l2_backoff.h"

#define CHECK(condition)                                                   \
    do {                                                                   \
        if (!(condition)) {                                                \
            (void) fprintf(stderr, "%s:%d: %s\n", __FILE__,                \
                          __LINE__, #condition);                           \
            abort();                                                       \
        }                                                                  \
    } while (0)


static void
test_address_and_table_identity(void)
{
    ngx_http_cache_turbo_l2_backoff_t redis = {0}, memcached = {0};
    struct sockaddr_in first = {.sin_family = AF_INET, .sin_port = htons(6379)};
    struct sockaddr_in copy;
    struct sockaddr_in other = {.sin_family = AF_INET, .sin_port = htons(6380)};
    ngx_addr_t peer = {(struct sockaddr *) &first, sizeof(first)};
    ngx_addr_t same = {(struct sockaddr *) &copy, sizeof(copy)};
    ngx_addr_t different = {(struct sockaddr *) &other, sizeof(other)};
    ngx_addr_t shorter = {(struct sockaddr *) &first, sizeof(first) - 1};

    memcpy(&copy, &first, sizeof(copy));
    ngx_current_msec = 100;
    ngx_http_cache_turbo_l2_backoff_clear(&redis, &peer);
    ngx_http_cache_turbo_l2_backoff_arm(&redis, &peer, 0);
    CHECK(redis.nslots == 0);

    ngx_http_cache_turbo_l2_backoff_arm(&redis, &peer, 10);
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&redis, &same, 10));
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &different, 10));
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &shorter, 10));
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&memcached, &peer, 10));
    CHECK(redis.nslots == 1 && memcached.nslots == 0);

    ngx_http_cache_turbo_l2_backoff_arm(&memcached, &peer, 20);
    ngx_http_cache_turbo_l2_backoff_arm(&redis, &same, 0);
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &same, 0));
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&redis, &same, 10));

    ngx_http_cache_turbo_l2_backoff_clear(&redis, &different);
    ngx_http_cache_turbo_l2_backoff_clear(&redis, &shorter);
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&redis, &peer, 10));
    ngx_http_cache_turbo_l2_backoff_clear(&redis, &same);
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &peer, 10));
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&memcached, &peer, 20));
    CHECK(redis.nslots == 1 && memcached.nslots == 1);
}


static void
test_capacity(void)
{
    ngx_http_cache_turbo_l2_backoff_t redis = {0}, memcached = {0};
    struct sockaddr_in address = {.sin_family = AF_INET};
    ngx_addr_t peer = {(struct sockaddr *) &address, sizeof(address)};
    unsigned int port;

    ngx_current_msec = 100;
    for (port = 1; port <= 16; port++) {
        address.sin_port = htons(port);
        ngx_http_cache_turbo_l2_backoff_arm(&redis, &peer, 10);
        ngx_http_cache_turbo_l2_backoff_arm(&memcached, &peer, 10);
    }

    /* A cleared slot stays reserved even when a new peer needs a slot. */
    address.sin_port = htons(1);
    ngx_http_cache_turbo_l2_backoff_clear(&redis, &peer);
    address.sin_port = htons(17);
    ngx_http_cache_turbo_l2_backoff_arm(&redis, &peer, 10);
    ngx_http_cache_turbo_l2_backoff_arm(&memcached, &peer, 10);
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &peer, 10));
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&memcached, &peer, 10));
    CHECK(redis.nslots == 16 && memcached.nslots == 16);

    address.sin_port = htons(1);
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&redis, &peer, 10));
    ngx_http_cache_turbo_l2_backoff_arm(&redis, &peer, 10);
    for (port = 1; port <= 16; port++) {
        address.sin_port = htons(port);
        CHECK(ngx_http_cache_turbo_l2_backoff_active(&redis, &peer, 10));
        CHECK(ngx_http_cache_turbo_l2_backoff_active(&memcached, &peer, 10));
    }
}


static void
test_deadlines(void)
{
    ngx_http_cache_turbo_l2_backoff_t table = {0};
    struct sockaddr_in address = {.sin_family = AF_INET};
    ngx_addr_t peer = {(struct sockaddr *) &address, sizeof(address)};

    ngx_current_msec = UINTPTR_MAX - 2;
    ngx_http_cache_turbo_l2_backoff_arm(&table, &peer, 5);
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&table, &peer, 5));
    ngx_current_msec = 1;
    CHECK(ngx_http_cache_turbo_l2_backoff_active(&table, &peer, 5));
    ngx_current_msec = 2;
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&table, &peer, 5));
    CHECK(table.slots[0].until == 0);

    /* A delay that lands exactly on zero keeps the unarmed sentinel. */
    ngx_current_msec = UINTPTR_MAX - 2;
    ngx_http_cache_turbo_l2_backoff_arm(&table, &peer, 3);
    CHECK(!ngx_http_cache_turbo_l2_backoff_active(&table, &peer, 3));
    CHECK(table.nslots == 1);
}


int
main(void)
{
    test_address_and_table_identity();
    test_capacity();
    test_deadlines();
    (void) puts("L2 backoff: address identity, independent capacity "
                "and deadlines passed");
    return 0;
}
