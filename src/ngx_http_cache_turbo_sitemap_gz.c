/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * gzip sitemap inflation (WARM-SITEMAP, row WS-GZIP). The contract is in
 * ngx_http_cache_turbo_sitemap.h.
 *
 * A pure function over an untrusted byte buffer: the caller owns the output
 * buffer (cap + 1 bytes), so the one-byte overflow is how a gzip bomb is
 * detected without ever inflating past the cap. zlib allocates only its own
 * inflate state (zalloc/zfree are Z_NULL: plain malloc; its 32 KiB window
 * is only allocated when the single Z_FINISH call does not reach the stream
 * end), and inflateEnd() runs on every path after inflateInit2() succeeded.
 * Without zlib inflate support (NGX_HTTP_CACHE_TURBO_GUNZIP false: no zlib,
 * or a dynamic module for a --with-zlib=<source> build without
 * http_gunzip_module) this file is an empty translation unit and the
 * crawler refuses gzip bodies itself.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_http_cache_turbo_sitemap.h"

#if (NGX_HTTP_CACHE_TURBO_GUNZIP)

#include <zlib.h>


ngx_int_t
ngx_http_cache_turbo_sitemap_gunzip(const u_char *in, size_t len,
    u_char *out, size_t cap, size_t *out_len, const char **why)
{
    int        zrc;
    ngx_int_t  rc;
    z_stream   zs;

    *out_len = 0;
    *why = NULL;

    if (len > NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT || cap > 0xfffffffe) {
        *why = "input over the size cap";
        return NGX_HTTP_CACHE_TURBO_SITEMAP_TOO_LARGE;
    }

    zs.zalloc = Z_NULL;
    zs.zfree = Z_NULL;
    zs.opaque = Z_NULL;
    zs.next_in = (Bytef *) in;
    zs.avail_in = (uInt) len;
    zs.next_out = out;
    zs.avail_out = (uInt) (cap + 1);

    /* gzip only (16 + windowBits): the magic already chose gzip, so a
     * zlib-format body is refused rather than auto-detected */
    zrc = inflateInit2(&zs, 16 + MAX_WBITS);
    if (zrc != Z_OK) {
        *why = (zrc == Z_MEM_ERROR) ? "out of memory" : "zlib init failed";
        return NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED;
    }

    /* one call: the whole input is in memory */
    zrc = inflate(&zs, Z_FINISH);
    *out_len = zs.total_out;

    switch (zrc) {

    case Z_STREAM_END:
        if (zs.total_out > cap) {
            rc = NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_TOO_LARGE;
            *why = "decompressed size over the cap";

        } else if (zs.avail_in != 0) {
            rc = NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD;
            *why = "trailing data after the gzip member";

        } else {
            rc = NGX_HTTP_CACHE_TURBO_SITEMAP_OK;
        }
        break;

    case Z_MEM_ERROR:
        rc = NGX_HTTP_CACHE_TURBO_SITEMAP_ABORTED;
        *why = "out of memory";
        break;

    case Z_DATA_ERROR:
    case Z_NEED_DICT:
    case Z_STREAM_ERROR:
        /* zs.msg points at a static string, valid after inflateEnd() */
        rc = NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD;
        *why = (zs.msg != NULL) ? zs.msg : "corrupt gzip data";
        break;

    default: /* Z_BUF_ERROR or Z_OK: no stream end */
        if (zs.avail_out == 0) {
            /* the first byte over the cap was written: stop there */
            rc = NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_TOO_LARGE;
            *why = "decompressed size over the cap";

        } else {
            rc = NGX_HTTP_CACHE_TURBO_SITEMAP_GZ_BAD;
            *why = "truncated gzip stream";
        }
        break;
    }

    (void) inflateEnd(&zs);

    return rc;
}

#endif /* NGX_HTTP_CACHE_TURBO_GUNZIP */
