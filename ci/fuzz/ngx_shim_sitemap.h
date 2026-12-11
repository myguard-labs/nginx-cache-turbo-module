/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Minimal nginx surface for the sitemap <loc> extractor
 * (src/ngx_http_cache_turbo_sitemap.c), shared by ci/fuzz/fuzz_sitemap.c and
 * ci/tests/unit/test_sitemap.c.
 *
 * The extractor body is sliced VERBATIM by extract_sitemap.sh into
 * generated_sitemap.inc (everything but its three #include lines). Its public
 * header is the SHIPPED one, included below, so caps, codes and the result
 * struct cannot drift. Only the core types and return codes it uses are
 * redefined here, faithfully to src/core (ngx_config.h, ngx_core.h,
 * ngx_string.h).
 */

#ifndef NGX_CACHE_TURBO_FUZZ_SITEMAP_SHIM_H
#define NGX_CACHE_TURBO_FUZZ_SITEMAP_SHIM_H

#include <stddef.h>
#include <stdint.h>

typedef intptr_t      ngx_int_t;
typedef uintptr_t     ngx_uint_t;
typedef unsigned char u_char;

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

#define NGX_OK     0
#define NGX_ERROR  -1
#define NGX_DONE   -4

#include "../../src/ngx_http_cache_turbo_sitemap.h"

#endif
