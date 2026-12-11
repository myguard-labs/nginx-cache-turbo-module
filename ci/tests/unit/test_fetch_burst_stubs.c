/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Link stubs for test_fetch_burst.c and test_fetch_head.c: the outward
 * calls of src/ngx_http_cache_turbo_fetch.c that those tests never reach.
 * test_fetch_head.c links the tree's real ngx_http_parse.c and ngx_string.c
 * and builds this file with TEST_FETCH_LINK_PARSERS, which drops their stubs.
 * This TU includes no nginx header on purpose, so one untyped definition
 * per symbol serves every nginx version; reaching any of them aborts the
 * test with the symbol's name.
 */

#include <stdio.h>
#include <stdlib.h>

#define TEST_FETCH_STUB(name)                                                \
    void name(void);                                                         \
    void name(void)                                                          \
    {                                                                        \
        (void) fprintf(stderr, "FAIL unexpected call: %s\n", #name);         \
        abort();                                                             \
    }

TEST_FETCH_STUB(SSL_ctrl)
TEST_FETCH_STUB(ngx_close_connection)
TEST_FETCH_STUB(ngx_cmp_sockaddr)
TEST_FETCH_STUB(ngx_connection_error)
TEST_FETCH_STUB(ngx_event_connect_peer)
TEST_FETCH_STUB(ngx_event_get_peer)
TEST_FETCH_STUB(ngx_handle_write_event)
TEST_FETCH_STUB(ngx_http_empty_handler)
TEST_FETCH_STUB(ngx_inet_addr)
TEST_FETCH_STUB(ngx_inet_get_port)
TEST_FETCH_STUB(ngx_sock_ntop)
TEST_FETCH_STUB(ngx_ssl_cleanup_ctx)
TEST_FETCH_STUB(ngx_ssl_create)
TEST_FETCH_STUB(ngx_ssl_create_connection)
TEST_FETCH_STUB(ngx_ssl_error)
TEST_FETCH_STUB(ngx_ssl_handshake)
TEST_FETCH_STUB(ngx_ssl_shutdown)

#ifndef TEST_FETCH_LINK_PARSERS
TEST_FETCH_STUB(ngx_atoof)
TEST_FETCH_STUB(ngx_cpystrn)
TEST_FETCH_STUB(ngx_http_parse_chunked)
TEST_FETCH_STUB(ngx_http_parse_header_line)
TEST_FETCH_STUB(ngx_http_parse_status_line)
TEST_FETCH_STUB(ngx_strncasecmp)
#endif
