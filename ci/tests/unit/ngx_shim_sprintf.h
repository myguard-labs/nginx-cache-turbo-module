/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ngx_sprintf() of the admin purge shims: it formats the production format
 * string. Include it after ngx_uint_t; the shim's allocator sets the bounds. */

static u_char  *ngx_test_alloc_start;
static u_char  *ngx_test_alloc_end;

static u_char *
ngx_sprintf(u_char *buf, const char *fmt, ...)
{
    enum { CONV_UI, CONV_STRING } conversions[2];
    va_list     ap;
    char        converted[256];
    size_t      available, i, j, nconv;
    int         n;

    /* nginx's %ui is standard printf's %lu for this uintptr_t-backed shim.
     * Preserve every other source byte so the test observes JSON field/order
     * mutations instead of regenerating the expected body itself. Abort on a
     * conversion the shim does not model instead of consuming the wrong vararg
     * type and accidentally blessing malformed production output. */
    nconv = 0;
    for (i = 0, j = 0; fmt[i] != '\0' && j + 1 < sizeof(converted); i++) {
        if (fmt[i] == '%' && fmt[i + 1] == 'u' && fmt[i + 2] == 'i'
            && j + 3 < sizeof(converted))
        {
            if (nconv == 2) {
                (void) fprintf(stderr, "shim ngx_sprintf: too many conversions\n");
                abort();
            }
            conversions[nconv++] = CONV_UI;
            converted[j++] = '%';
            converted[j++] = 'l';
            converted[j++] = 'u';
            i += 2;
        } else if (fmt[i] == '%' && fmt[i + 1] == 's') {
            if (nconv == 2) {
                (void) fprintf(stderr, "shim ngx_sprintf: too many conversions\n");
                abort();
            }
            conversions[nconv++] = CONV_STRING;
            converted[j++] = fmt[i];
            converted[j++] = fmt[++i];
        } else if (fmt[i] == '%') {
            (void) fprintf(stderr, "shim ngx_sprintf: unsupported format \"%s\"\n",
                           fmt);
            abort();
        } else {
            converted[j++] = fmt[i];
        }
    }
    if (fmt[i] != '\0') {
        (void) fprintf(stderr, "shim ngx_sprintf: converted format overflow\n");
        abort();
    }
    converted[j] = '\0';

    if (buf < ngx_test_alloc_start || buf >= ngx_test_alloc_end) {
        (void) fprintf(stderr, "shim ngx_sprintf: destination outside allocation\n");
        abort();
    }
    available = (size_t) (ngx_test_alloc_end - buf);

    va_start(ap, fmt);
    if (nconv == 0) {
        n = snprintf((char *) buf, available, "%s", converted);
    } else if (nconv == 1 && conversions[0] == CONV_UI) {
        ngx_uint_t  value = va_arg(ap, ngx_uint_t);

        n = snprintf((char *) buf, available, converted,
                     (unsigned long) value);
    } else if (nconv == 1 && conversions[0] == CONV_STRING) {
        const char  *value = va_arg(ap, const char *);

        n = snprintf((char *) buf, available, converted, value);
    } else if (conversions[0] == CONV_UI
               && conversions[1] == CONV_UI)
    {
        ngx_uint_t  first = va_arg(ap, ngx_uint_t);
        ngx_uint_t  second = va_arg(ap, ngx_uint_t);

        n = snprintf((char *) buf, available, converted,
                     (unsigned long) first, (unsigned long) second);
    } else if (conversions[0] == CONV_STRING
               && conversions[1] == CONV_STRING)
    {
        const char  *first = va_arg(ap, const char *);
        const char  *second = va_arg(ap, const char *);

        n = snprintf((char *) buf, available, converted, first, second);
    } else {
        (void) fprintf(stderr, "shim ngx_sprintf: unsupported conversion order\n");
        abort();
    }
    va_end(ap);

    if (n < 0 || (size_t) n >= available) {
        (void) fprintf(stderr, "shim ngx_sprintf: destination allocation overflow\n");
        abort();
    }
    return buf + n;
}
