/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Unit tests for the path-form warm sitemap read (WS-PATH-READ-OFF-LOOP).
 * src/ngx_http_cache_turbo_crawl.c is included whole, so its read, thread
 * task, stop, end and re-arm code is the production code; it compiles
 * against the real headers of a configured nginx tree and links that tree's
 * ngx_rbtree.c (timers), ngx_palloc.c, ngx_alloc.c, ngx_array.c (the crawl
 * pool) and ngx_string.c (the log text). The read runs against real files
 * in a private temporary warm_dir; ngx_fd_info and ngx_read_fd go through
 * pass-through seams that can inject a fault, malloc and free (crawl.c's
 * only users are the thread's read buffer and its release) go through
 * counting seams, and the open walk is a stub that opens dir/rel with
 * O_NOFOLLOW (optionally after a fixed delay).
 *
 * The thread pool is simulated: ngx_thread_task_post() keeps the task, the
 * test runs its handler (the "thread") and then its completion event (the
 * loop), so every lifecycle event can happen while the read is in flight.
 *
 * Groups: positive (the read leaves the event loop, the beat keeps the lease
 * past LEASE_TTL while it is pending, the document reaches the parser intact
 * on both paths, the thread's buffer is the file's size + 1), boundary (an
 * empty and an exactly SITEMAP_MAX_INPUT file), error (every refusal, thread
 * and inline, with the exact log line; a failed post reads inline; a failed
 * task or thread buffer allocation is out of memory), negative (a
 * stop, an exit, a graceful quit or a lost lease while the read is in flight
 * never ends the crawl early and never parses; a lease lost before the post
 * never touches the filesystem; every thread buffer is freed exactly once
 * and nothing else is).
 *
 * -DTEST_HEAD_BASELINE compiles out every candidate-only reference so the
 * same cases run against a crawl.c without the thread offload (negative
 * control: the off-loop case must fail with "loop stalled").
 *
 *   make -C ci/tests/unit check-crawl-read   (needs a configured nginx tree)
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>


/* ---- filesystem seams (pass-through unless a fault is armed) ---------- */

static int test_fd_info(ngx_fd_t fd, ngx_file_info_t *fi);
static ssize_t test_read_fd(ngx_fd_t fd, void *buf, size_t n);
void *test_malloc(size_t n);
void test_free(void *p);

#undef ngx_fd_info
#define ngx_fd_info  test_fd_info
#undef ngx_read_fd
#define ngx_read_fd  test_read_fd
#define malloc       test_malloc
#define free         test_free

#include "../../../src/ngx_http_cache_turbo_sitemap.h"

static ngx_int_t test_sitemap_start(ngx_http_cache_turbo_sitemap_ctx_t *sc,
    const u_char *buf, size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res);
static ngx_int_t test_sitemap_parse_hosts(const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res);

#if (NGX_THREADS)
static ngx_uint_t fail_parse_alloc;
static void *test_crawl_pcalloc(ngx_pool_t *pool, size_t size);
#define ngx_pcalloc  test_crawl_pcalloc
#endif

#define ngx_http_cache_turbo_sitemap_start  test_sitemap_start
#define ngx_http_cache_turbo_sitemap_parse_hosts  test_sitemap_parse_hosts
#include "../../../src/ngx_http_cache_turbo_crawl.c"
#undef ngx_http_cache_turbo_sitemap_start
#undef ngx_http_cache_turbo_sitemap_parse_hosts
#if (NGX_THREADS)
#undef ngx_pcalloc
#endif

#undef malloc
#undef free

#include "crawl_test_stubs.h"

#include <sys/stat.h>


#if (NGX_THREADS) && !defined(TEST_HEAD_BASELINE)
#define TEST_THREADED  1
#else
#define TEST_THREADED  0
#endif

#define TEST_PID       100
#define TEST_SLOW_MS   1000  /* injected open delay; a loop-side step that
                              * took at least this slept inline */
#define TEST_NLOGS     32

#define TEST_MAX       NGX_HTTP_CACHE_TURBO_SITEMAP_MAX_INPUT


#if (NGX_THREADS)
static void *
test_crawl_pcalloc(ngx_pool_t *pool, size_t size)
{
    if (fail_parse_alloc
        && size == sizeof(ngx_http_cache_turbo_crawl_parse_t))
    {
        fail_parse_alloc = 0;
        return NULL;
    }

    return ngx_pcalloc(pool, size);
}
#endif




/* ---- harness state ---------------------------------------------------- */

static int failures_at_setup;




typedef struct {
    ngx_uint_t  level;
    ngx_err_t   err;
    char        text[2048];
} test_log_line_t;

static test_log_line_t  logs[TEST_NLOGS];
static ngx_uint_t       nlogs;

static ngx_uint_t       in_task;       /* the "thread" is running */
static ngx_uint_t       log_in_task;
static ngx_uint_t       open_calls, open_in_task;
static ngx_uint_t       fdinfo_calls, fdinfo_in_task;
static ngx_uint_t       read_calls, read_in_task;
static ngx_uint_t       parse_calls, parse_equal, parse_large;
static size_t           parse_len, parse_usable;
static ngx_msec_t       slow_open_ms;
static u_char          *post_buf;       /* the buffer a task post carried */
static u_char          *parse_buf;
static ngx_uint_t       alloc_calls, alloc_in_task, alloc_ok, alloc_fail;
static size_t           alloc_size;     /* the last malloc's request */
static u_char          *alloc_ptr;      /* ... and its result */
static ngx_uint_t       buf_frees, foreign_frees;
static u_char          *max_pattern;    /* FX_MAX content */
static ngx_err_t        fault_fstat, fault_read;
static ngx_uint_t       fault_short;
static int              last_fd;

static char             test_dir[64];
static size_t           expect_len;
static const u_char    *expect_bytes;   /* NULL: compare the length only */

static const u_char     test_doc[] =
    "<?xml version=\"1.0\"?>\n<urlset xmlns="
    "\"http://www.sitemaps.org/schemas/sitemap/0.9\"></urlset>\n";

static ngx_str_t                           test_host = ngx_string("warm.test");


static ngx_msec_t
wall_ms(void)
{
    struct timespec  ts;

    (void) clock_gettime(CLOCK_MONOTONIC, &ts);

    return (ngx_msec_t) ts.tv_sec * 1000 + (ngx_msec_t) (ts.tv_nsec / 1000000);
}


static void
sleep_ms(ngx_msec_t ms)
{
    struct timespec  ts;

    ts.tv_sec = (time_t) (ms / 1000);
    ts.tv_nsec = (long) (ms % 1000) * 1000000;

    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* the remainder */
    }
}


/* ---- nginx and module stubs ------------------------------------------- */

void
ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...)
{
    u_char   *p;
    va_list   args;

    if (in_task) {
        log_in_task++;
    }

    if (nlogs == TEST_NLOGS) {
        return;
    }

    va_start(args, fmt);
    p = ngx_vslprintf((u_char *) logs[nlogs].text,
                      (u_char *) logs[nlogs].text
                      + sizeof(logs[nlogs].text) - 1, fmt, args);
    va_end(args);
    *p = '\0';

    logs[nlogs].level = level;
    logs[nlogs].err = err;
    nlogs++;
}


void
ngx_shmtx_lock(ngx_shmtx_t *mtx)
{
}


void
ngx_shmtx_unlock(ngx_shmtx_t *mtx)
{
}




ngx_int_t
ngx_http_cache_turbo_fetch_start(ngx_http_core_srv_conf_t *cscf,
    ngx_http_cache_turbo_fetch_req_t *req,
    ngx_http_cache_turbo_fetch_pt handler, void *data)
{
    /* the parse keeps no <loc>: a path-form crawl never fetches here */
    TEST_UNREACHED("fetch_start");
}


#if (NGX_HTTP_CACHE_TURBO_GUNZIP)
ngx_int_t
ngx_http_cache_turbo_sitemap_gunzip(const u_char *in, size_t len,
    u_char *out, size_t cap, size_t *out_len, const char **why)
{
    TEST_UNREACHED("sitemap_gunzip");
}
#endif


/* Is buf a large (malloc) allocation of the crawl pool? */
static ngx_uint_t
pool_large_has(ngx_pool_t *pool, void *buf)
{
    ngx_pool_large_t  *l;

    for (l = pool->large; l != NULL; l = l->next) {
        if (l->alloc == buf) {
            return 1;
        }
    }

    return 0;
}


static ngx_int_t
test_sitemap_parse_hosts(const u_char *buf, size_t len,
    const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    ngx_http_cache_turbo_crawl_t  *crawl = ctx;

    parse_calls++;
    parse_len = len;
    parse_equal = (len == expect_len)
                  && (expect_bytes == NULL
                      || ngx_memcmp(buf, expect_bytes, len) == 0);
    parse_large = pool_large_has(crawl->pool, (void *) buf);
    parse_usable = parse_large ? malloc_usable_size((void *) buf) : 0;
    parse_buf = (u_char *) buf;

    CHECK(nhosts == 1 && hosts[0].len == test_host.len,
          "parse: not the unit's allowed hosts");

    ngx_memzero(res, sizeof(*res));
    res->kind = NGX_HTTP_CACHE_TURBO_SITEMAP_URLSET;
    res->kept = 0;

    return NGX_HTTP_CACHE_TURBO_SITEMAP_OK;
}


static ngx_int_t
test_sitemap_start(ngx_http_cache_turbo_sitemap_ctx_t *sc, const u_char *buf,
    size_t len, const ngx_str_t *hosts, ngx_uint_t nhosts,
    ngx_http_cache_turbo_sitemap_loc_pt handler, void *ctx,
    ngx_http_cache_turbo_sitemap_res_t *res)
{
    (void) test_sitemap_parse_hosts(buf, len, hosts, nhosts, handler, ctx, res);
    return ngx_http_cache_turbo_sitemap_start(sc, buf, len, hosts, nhosts,
                                              handler, ctx, res);
}


ngx_fd_t
ngx_http_cache_turbo_warm_open_beneath(const u_char *dir, u_char *rel,
    ngx_err_t *err, ngx_uint_t *symlink)
{
    int   fd;
    char  path[256];

    open_calls++;
    if (in_task) {
        open_in_task++;
    }

    CHECK(strcmp((const char *) dir, test_dir) == 0,
          "open: dir is not the unit's warm_dir");
    CHECK(strcmp((const char *) rel, "sitemap.xml") == 0,
          "open: rel is not the declared path");

    if (slow_open_ms) {
        sleep_ms(slow_open_ms);
    }

    *err = 0;
    *symlink = 0;

    (void) snprintf(path, sizeof(path), "%s/%s", dir, rel);

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd == -1) {
        *err = errno;
        *symlink = (errno == ELOOP);
        return NGX_INVALID_FILE;
    }

    last_fd = fd;

    return fd;
}


static int
test_fd_info(ngx_fd_t fd, ngx_file_info_t *fi)
{
    fdinfo_calls++;
    if (in_task) {
        fdinfo_in_task++;
    }

    if (fault_fstat) {
        errno = fault_fstat;
        return -1;
    }

    return fstat(fd, fi);
}


static ssize_t
test_read_fd(ngx_fd_t fd, void *buf, size_t n)
{
    read_calls++;
    if (in_task) {
        read_in_task++;
    }

    if (fault_read) {
        errno = fault_read;
        return -1;
    }

    if (fault_short && n > 0) {
        n--;
    }

    return read(fd, buf, n);
}


/* crawl.c's malloc: counts, notes the request, can fail. */
void *
test_malloc(size_t n)
{
    alloc_calls++;
    if (in_task) {
        alloc_in_task++;
    }

    alloc_size = n;

    if (alloc_fail) {
        alloc_ptr = NULL;
        return NULL;
    }

    alloc_ptr = malloc(n);
    alloc_ok += (alloc_ptr != NULL);

    return alloc_ptr;
}


/* crawl.c's free (ngx_free): NULL is a no-op, as for free(); anything but
 * the last malloc'd buffer is counted as foreign (and still freed, so ASan
 * reports a bad free). */
void
test_free(void *p)
{
    if (p == NULL) {
        return;
    }

    if (p == alloc_ptr) {
        buf_frees++;

    } else {
        foreign_frees++;
    }

    free(p);
}


#if (TEST_THREADED)

/* Does the crawl pool hold a large block of SITEMAP_MAX_INPUT or more? */
static ngx_uint_t
pool_has_max_block(ngx_pool_t *pool)
{
    ngx_pool_large_t  *l;

    for (l = pool->large; l != NULL; l = l->next) {
        if (l->alloc != NULL && malloc_usable_size(l->alloc) >= TEST_MAX) {
            return 1;
        }
    }

    return 0;
}


/* Posted: no read buffer exists yet, neither a malloc nor a pool block. */
static void
check_posted_bare(void)
{
    CHECK(post_buf == NULL && alloc_calls == 0
          && !pool_has_max_block(test_unit.crawl->pool),
          "a read buffer was allocated before the post");
}


/* The task ran: one malloc, in the thread, of the file's size + 1. */
static void
check_thread_alloc(void)
{
    CHECK(alloc_calls == 1 && alloc_in_task == 1
          && alloc_size == expect_len + 1,
          "the thread buffer is not the file's size + 1");
}


/* Completed: the parse read the thread's own malloc, not a pool block, and
 * it was given back right after the parse. */
static void
check_thread_parsed(void)
{
    CHECK(parse_buf != NULL && parse_buf == alloc_ptr && !parse_large
          && buf_frees == 1, "parse did not see the thread's buffer");
}

#endif


/* ---- the simulated thread pool ---------------------------------------- */

#if (NGX_THREADS)

static long                tp_storage[8];   /* an opaque pool address */
#define TEST_TP            ((ngx_thread_pool_t *) tp_storage)

static ngx_thread_task_t  *posted_task;
static ngx_uint_t          task_allocs, task_posts, task_alloc_fail;
static ngx_int_t           post_rc;


ngx_thread_task_t *
ngx_thread_task_alloc(ngx_pool_t *pool, size_t size)
{
    ngx_thread_task_t  *task;

    task_allocs++;

    if (task_alloc_fail) {
        return NULL;
    }

    task = ngx_pcalloc(pool, sizeof(ngx_thread_task_t) + size);
    if (task == NULL) {
        return NULL;
    }

    task->ctx = task + 1;

    return task;
}


ngx_int_t
ngx_thread_task_post(ngx_thread_pool_t *tp, ngx_thread_task_t *task)
{
    task_posts++;
#if (TEST_THREADED)
    post_buf = ((ngx_http_cache_turbo_crawl_read_t *) task->ctx)->buf;
#endif

    CHECK(tp == TEST_TP, "post: not the declaring block's pool");
    CHECK(posted_task == NULL, "post: a second task while one is queued");

    if (post_rc != NGX_OK) {
        return post_rc;
    }

    task->event.active = 1;
    posted_task = task;

    return NGX_OK;
}

#endif


/* ---- event helpers ---------------------------------------------------- */



/* The first beat (election, start crawl, source step), timed on the wall
 * clock: everything it does runs in the event loop. */
static ngx_msec_t
start_crawl(void)
{
    ngx_msec_t  t0;

    t0 = wall_ms();
    beat();

    return wall_ms() - t0;
}


#if (TEST_THREADED)

/* The pool thread runs the queued task; the crawl pool must not move. */
static void
run_task(void)
{
    u_char            *last, *cur_last;
    ngx_pool_t        *pool, *current;
    ngx_pool_large_t  *large;

    if (posted_task == NULL || test_unit.crawl == NULL) {
        CHECK(0, "run_task: no read task in flight");
        return;
    }

    pool = test_unit.crawl->pool;
    last = pool->d.last;
    current = pool->current;
    cur_last = current->d.last;
    large = pool->large;

    in_task = 1;
    posted_task->handler(posted_task->ctx, &test_log);
    in_task = 0;

    CHECK(pool->d.last == last && pool->current == current
          && current->d.last == cur_last && pool->large == large,
          "the thread allocated from the crawl pool");
}


/* nginx's completion: complete=1, active=0, then the handler, once. */
static void
complete_task(void)
{
    ngx_event_t  *ev;

    if (posted_task == NULL) {
        CHECK(0, "complete_task: no read task in flight");
        return;
    }

    ev = &posted_task->event;
    posted_task = NULL;

    ev->complete = 1;
    ev->active = 0;
    ev->handler(ev);
    run_posted();
}

#endif


#if (TEST_THREADED)


#endif


/* ---- log helpers ------------------------------------------------------ */

static ngx_uint_t
logs_with(const char *s)
{
    ngx_uint_t  i, n;

    n = 0;
    for (i = 0; i < nlogs; i++) {
        if (strstr(logs[i].text, s) != NULL) {
            n++;
        }
    }

    return n;
}


static ngx_uint_t
end_lines(void)
{
    return logs_with("\" ended: result=");
}


/* Exactly one end line, with this result. */
static ngx_uint_t
ended_with(const char *result)
{
    char  want[64];

    (void) snprintf(want, sizeof(want), "ended: result=%s ", result);

    return end_lines() == 1 && logs_with(want) == 1;
}


static ngx_uint_t
error_lines(void)
{
    ngx_uint_t  i, n;

    n = 0;
    for (i = 0; i < nlogs; i++) {
        n += (logs[i].level == NGX_LOG_ERR);
    }

    return n;
}


/* Exactly one [error] line, the full refusal text, with this errno. */
static ngx_uint_t
refused_with(const char *why, ngx_err_t err)
{
    char        want[512];
    ngx_uint_t  i, n;

    (void) snprintf(want, sizeof(want),
                    "cache_turbo: warm sitemap \"%s/sitemap.xml\" of server "
                    "\"warm.test\" refused: %s", test_dir, why);

    n = 0;
    for (i = 0; i < nlogs; i++) {
        if (logs[i].level == NGX_LOG_ERR && strcmp(logs[i].text, want) == 0
            && logs[i].err == err)
        {
            n++;
        }
    }

    return n == 1 && error_lines() == 1;
}


static void
dump_logs(void)
{
    ngx_uint_t  i;

    for (i = 0; i < nlogs; i++) {
        (void) fprintf(stderr, "  log[%u] level=%u err=%d: %s\n",
                       (unsigned) i, (unsigned) logs[i].level,
                       (int) logs[i].err, logs[i].text);
    }
}


/* ---- fixtures --------------------------------------------------------- */

typedef enum {
    FX_DOC = 0,     /* a small urlset */
    FX_EMPTY,       /* 0 bytes */
    FX_MAX,         /* exactly SITEMAP_MAX_INPUT bytes */
    FX_OVER,        /* SITEMAP_MAX_INPUT + 1 bytes */
    FX_MISSING,     /* no sitemap.xml */
    FX_SYMLINK,     /* sitemap.xml -> target.xml */
    FX_DIR,         /* sitemap.xml is a directory */
    FX_HARDLINK     /* sitemap.xml has a second name */
} test_fixture_e;


static void
fixture_file(const char *name, off_t size, ngx_uint_t doc)
{
    int   fd;
    char  path[256];

    (void) snprintf(path, sizeof(path), "%s/%s", test_dir, name);

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd == -1) {
        perror("fixture open");
        exit(2);
    }

    if (doc) {
        if (write(fd, test_doc, sizeof(test_doc) - 1)
            != (ssize_t) (sizeof(test_doc) - 1))
        {
            perror("fixture write");
            exit(2);
        }

    } else if (ftruncate(fd, size) == -1) {
        perror("fixture ftruncate");
        exit(2);
    }

    (void) close(fd);
}


/* A max-size file of nonzero, position-dependent bytes (the last one too),
 * so a short, shifted or truncated read cannot compare equal. */
static void
fixture_pattern(const char *name)
{
    int         fd;
    char        path[256];
    size_t      i;

    if (max_pattern == NULL) {
        max_pattern = malloc(TEST_MAX);
        if (max_pattern == NULL) {
            perror("fixture malloc");
            exit(2);
        }

        for (i = 0; i < TEST_MAX; i++) {
            max_pattern[i] = (i % 2 == 0) ? ' ' : '\n';
        }
        ngx_memcpy(max_pattern, "<urlset>", sizeof("<urlset>") - 1);
        ngx_memcpy(max_pattern + TEST_MAX - (sizeof("</urlset>") - 1),
                   "</urlset>", sizeof("</urlset>") - 1);
    }

    (void) snprintf(path, sizeof(path), "%s/%s", test_dir, name);

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd == -1
        || write(fd, max_pattern, TEST_MAX) != (ssize_t) TEST_MAX)
    {
        perror("fixture pattern");
        exit(2);
    }

    (void) close(fd);
}


static void
fixture_make(test_fixture_e fx)
{
    char  a[256], b[256];

    (void) snprintf(a, sizeof(a), "%s/sitemap.xml", test_dir);
    (void) snprintf(b, sizeof(b), "%s/target.xml", test_dir);

    expect_bytes = NULL;

    switch (fx) {

    case FX_DOC:
        fixture_file("sitemap.xml", 0, 1);
        expect_bytes = test_doc;
        expect_len = sizeof(test_doc) - 1;
        break;

    case FX_EMPTY:
        fixture_file("sitemap.xml", 0, 0);
        expect_len = 0;
        break;

    case FX_MAX:
        fixture_pattern("sitemap.xml");
        expect_bytes = max_pattern;
        expect_len = TEST_MAX;
        break;

    case FX_OVER:
        fixture_file("sitemap.xml", (off_t) TEST_MAX + 1, 0);
        break;

    case FX_MISSING:
        break;

    case FX_SYMLINK:
        fixture_file("target.xml", 0, 1);
        if (symlink("target.xml", a) == -1) {
            perror("fixture symlink");
            exit(2);
        }
        break;

    case FX_DIR:
        if (mkdir(a, 0755) == -1) {
            perror("fixture mkdir");
            exit(2);
        }
        break;

    case FX_HARDLINK:
        fixture_file("sitemap.xml", 0, 1);
        if (link(a, b) == -1) {
            perror("fixture link");
            exit(2);
        }
        break;
    }
}


static void
fixture_remove(void)
{
    char  path[256];

    (void) snprintf(path, sizeof(path), "%s/sitemap.xml", test_dir);
    if (rmdir(path) == -1) {
        (void) unlink(path);
    }

    (void) snprintf(path, sizeof(path), "%s/target.xml", test_dir);
    (void) unlink(path);

    (void) rmdir(test_dir);
}


/* ---- setup / teardown ------------------------------------------------- */

static void
counters_reset(void)
{
    nlogs = 0;
    in_task = 0;
    log_in_task = 0;
    open_calls = open_in_task = 0;
    fdinfo_calls = fdinfo_in_task = 0;
    read_calls = read_in_task = 0;
    parse_calls = parse_equal = parse_large = 0;
    parse_len = parse_usable = 0;
    slow_open_ms = 0;
    post_buf = NULL;
    parse_buf = NULL;
    alloc_calls = alloc_in_task = alloc_ok = alloc_fail = 0;
    alloc_size = 0;
    alloc_ptr = NULL;
    buf_frees = foreign_frees = 0;
    fault_fstat = fault_read = 0;
    fault_short = 0;
    last_fd = -1;

#if (NGX_THREADS)
    posted_task = NULL;
    task_allocs = task_posts = task_alloc_fail = 0;
    fail_parse_alloc = 0;
    post_rc = NGX_OK;
#endif
}


/* Fresh worker state for a path-form unit reading warm_dir/sitemap.xml:
 * threaded = the declaring block has `aio threads`. Nothing runs yet. */
static void
setup_path(const char *name, ngx_uint_t threaded, test_fixture_e fx)
{
    test_name = name;
    failures_at_setup = failures;

    ngx_rbtree_init(&ngx_event_timer_rbtree, &test_timer_sentinel,
                    ngx_rbtree_insert_timer_value);
    ngx_queue_init(&ngx_posted_events);
    ngx_queue_init(&ngx_posted_next_events);

    test_time.sec = 1000000;
    ngx_current_msec = 5000;
    ngx_pid = TEST_PID;
    ngx_process = NGX_PROCESS_WORKER;
    ngx_exiting = 0;
    ngx_quit = 0;
    ngx_terminate = 0;

    counters_reset();

    (void) snprintf(test_dir, sizeof(test_dir), "/tmp/ct-crawl-read-XXXXXX");
    if (mkdtemp(test_dir) == NULL) {
        perror("mkdtemp");
        exit(2);
    }
    fixture_make(fx);

    crawl_test_link_zone();
    test_lcf.warm_interval = 60;
    test_lcf.warm_rate = 1000;
    test_lcf.warm_max = 10;
    test_lcf.warm_dir.data = (u_char *) test_dir;
    test_lcf.warm_dir.len = strlen(test_dir);

    ngx_memzero(&test_sm, sizeof(test_sm));
    ngx_str_set(&test_sm.value, "sitemap.xml");
    test_sm.url = 0;

    ngx_memzero(&test_cscf, sizeof(test_cscf));
    test_cscf.server_name = test_host;

    ngx_memzero(&test_unit, sizeof(test_unit));
    test_unit.cscf = &test_cscf;
    test_unit.lcf = &test_lcf;
    test_unit.sm = &test_sm;
    test_unit.hosts = &test_host;
    test_unit.nhosts = 1;
    test_unit.host_max = test_host.len;
    test_unit.timer.handler = ngx_http_cache_turbo_crawl_unit_fire;
    test_unit.timer.data = &test_unit;
    test_unit.timer.log = &test_log;
    test_unit.timer.cancelable = 1;
#if (TEST_THREADED)
    test_unit.tp = threaded ? TEST_TP : NULL;
#endif

    crawl_test_link_crawler();
}


static void
teardown(void)
{
    if (test_unit.crawl != NULL) {
        /* every test ends its crawl: a live one here is a stuck crawl */
        CHECK(0, "teardown: a crawl is still live");
    }

    CHECK(log_in_task == 0, "the thread logged");
    CHECK(alloc_calls == alloc_in_task, "crawl.c malloc'd on the loop");
    CHECK(buf_frees == alloc_ok, "a thread buffer was not freed exactly once");
    CHECK(foreign_frees == 0, "crawl.c freed memory it did not malloc");
    CHECK(last_fd == -1 || (fcntl(last_fd, F_GETFD) == -1 && errno == EBADF),
          "the sitemap fd was not closed");

    if (failures != failures_at_setup) {
        dump_logs();
    }

    if (test_unit.timer.timer_set) {
        ngx_del_timer(&test_unit.timer);
    }
    if (test_crawler.beat.timer_set) {
        ngx_del_timer(&test_crawler.beat);
    }
    ngx_http_cache_turbo_crawler = NULL;

    fixture_remove();
}


static ngx_uint_t
rearmed(const char *reason)
{
    return test_unit.timer.timer_set && test_unit.reason != NULL
           && ngx_strcmp(test_unit.reason, reason) == 0;
}


/* ---- positive --------------------------------------------------------- */

#if (TEST_THREADED) || defined(TEST_HEAD_BASELINE)

/* The row: with a slow warm_dir filesystem (every open takes TEST_SLOW_MS)
 * the step that starts the read returns at once; the open and read happen
 * only when the pool thread runs the task, and the heartbeat keeps the
 * lease for longer than LEASE_TTL while the read is pending. */
static void
test_off_loop(void)
{
    char        msg[128];
    ngx_msec_t  ms;
    ngx_uint_t  i;

    setup_path("off_loop", 1, FX_DOC);
    slow_open_ms = TEST_SLOW_MS;

    ms = start_crawl();

    (void) snprintf(msg, sizeof(msg), "loop stalled %lu ms (open delay %d ms)",
                    (unsigned long) ms, TEST_SLOW_MS);
    CHECK(ms < TEST_SLOW_MS, msg);
    CHECK(open_calls == 0, "open ran inside the step on the loop");
    CHECK(read_calls == 0, "read ran inside the step on the loop");
    CHECK(test_crawler.owner == 1, "not elected");

#if (TEST_THREADED)
    CHECK(task_posts == 1 && posted_task != NULL, "no read task posted");
    CHECK(parse_calls == 0, "parsed before the read");
    CHECK(test_unit.crawl != NULL && test_unit.crawl->reading,
          "the crawl is not reading");
    CHECK(end_lines() == 0, "ended before the read");
    check_posted_bare();

    for (i = 0; i < 4; i++) {
        test_time.sec += 10;
        ngx_current_msec += 10000;
        beat();
        CHECK(test_rec.owner == TEST_PID && test_crawler.owner == 1,
              "the lease was lost while the read was pending");
        CHECK(test_unit.crawl != NULL && test_unit.crawl->reading
              && !test_unit.crawl->stop,
              "the pending read did not survive a beat");
    }

    ms = wall_ms();
    run_task();
    ms = wall_ms() - ms;

    CHECK(ms >= TEST_SLOW_MS, "the slow open did not run in the task");
    CHECK(open_calls == 1 && open_in_task == 1, "open not in the thread");
    CHECK(fdinfo_calls == 1 && fdinfo_in_task == 1, "fstat not in the thread");
    CHECK(read_calls == 1 && read_in_task == 1, "read not in the thread");
    CHECK(parse_calls == 0, "parsed in the thread");
    check_thread_alloc();

    complete_task();

    CHECK(parse_calls == 1 && parse_equal, "parse did not see the document");
    CHECK(ended_with("done") && logs_with("result=done sitemaps=1 ") == 1,
          "not ended done with one sitemap");
    CHECK(rearmed("interval"), "interval not re-armed");
    check_thread_parsed();
#else
    (void) i;
#endif

    teardown();
}

#endif


/* Inline (no `aio threads`): today's read, with today's size + 1 buffer
 * allocated after fstat. */
static void
test_delivers_inline(void)
{
    setup_path("delivers_inline", 0, FX_DOC);

    (void) start_crawl();

    CHECK(open_calls == 1 && open_in_task == 0, "open not inline");
    CHECK(read_calls == 1 && read_in_task == 0, "read not inline");
    CHECK(parse_calls == 1 && parse_equal && parse_len == expect_len,
          "parse did not see the document");
    CHECK(!parse_large, "inline read used a large buffer for a small file");
    CHECK(alloc_calls == 0, "the inline read malloc'd");
    CHECK(ended_with("done") && logs_with("result=done sitemaps=1 ") == 1,
          "not ended done with one sitemap");
    CHECK(error_lines() == 0, "an error was logged");
    CHECK(rearmed("interval"), "interval not re-armed");
#if (NGX_THREADS)
    CHECK(task_allocs == 0 && task_posts == 0, "a task without aio threads");
#endif

    teardown();
}


/* ---- boundary --------------------------------------------------------- */

static void
test_boundary(const char *name, ngx_uint_t threaded, test_fixture_e fx)
{
    setup_path(name, threaded, fx);

    (void) start_crawl();

#if (TEST_THREADED)
    if (threaded) {
        check_posted_bare();
        run_task();
        check_thread_alloc();
        complete_task();
    }
#endif

    run_posted_next();
#if (TEST_THREADED)
    if (threaded) {
        check_thread_parsed();
    }
#endif

    CHECK(threaded || alloc_calls == 0, "the inline read malloc'd");
    CHECK(parse_calls == 1 && parse_len == expect_len && parse_equal,
          "parse did not see the whole file");
    CHECK(ended_with("done"), "not ended done");
    CHECK(error_lines() == 0, "an error was logged");

    teardown();
}


/* ---- error: refusals, thread and inline -------------------------------- */

#if (TEST_THREADED)
static void
test_stop_during_parse(ngx_uint_t exiting)
{
    setup_path(exiting ? "exit_during_parse" : "stop_during_parse", 1, FX_MAX);
    (void) start_crawl();
    run_task();
    complete_task();

    CHECK(parse_calls == 1 && parse_equal && parse_buf == alloc_ptr,
          "large parse did not start with the thread's buffer");
    CHECK(buf_frees == 0 && !ngx_queue_empty(&ngx_posted_next_events),
          "large parse did not retain the thread's buffer across turns");

    if (exiting) {
        ngx_exiting = 1;
        run_posted_next();
        CHECK(ended_with("aborted"), "parse ran to completion during exit");
        CHECK(!test_unit.timer.timer_set, "exiting parse rearmed a timer");

    } else {
        ngx_http_cache_turbo_crawl_unit_stop(&test_unit, "superseded");
        CHECK(ended_with("superseded"), "stopped parse did not end the crawl");
    }

    CHECK(ngx_queue_empty(&ngx_posted_next_events),
          "stopped parse left a posted continuation");
    CHECK(buf_frees == 1, "stopped parse did not free the thread's buffer");
    teardown();
}


static void
test_parse_context_alloc_fails(void)
{
    setup_path("parse_context_alloc_fails", 1, FX_MAX);
    (void) start_crawl();
    run_task();
    check_thread_alloc();

    fail_parse_alloc = 1;
    complete_task();

    CHECK(!fail_parse_alloc, "parse allocation fault was not reached");
    CHECK(ended_with("nomem"), "failed parse allocation did not end nomem");
    CHECK(parse_calls == 0 && ngx_queue_empty(&ngx_posted_next_events),
          "failed parse allocation started a scan");
    CHECK(buf_frees == 1, "failed parse allocation leaked the thread buffer");
    teardown();
}
#endif


typedef struct {
    const char      *name;
    test_fixture_e   fx;
    ngx_err_t        fault_fstat;
    ngx_err_t        fault_read;
    ngx_uint_t       fault_short;
    const char      *why;
    ngx_err_t        err;
} test_refusal_t;

static const test_refusal_t  refusals[] = {
    { "refuse_symlink", FX_SYMLINK, 0, 0, 0, "symlink in path", 0 },
    { "refuse_missing", FX_MISSING, 0, 0, 0, "open failed", ENOENT },
    { "refuse_fstat", FX_DOC, EIO, 0, 0, "fstat failed", EIO },
    { "refuse_dir", FX_DIR, 0, 0, 0, "not a regular file", 0 },
    { "refuse_hardlink", FX_HARDLINK, 0, 0, 0,
      "file link count is not 1 (hard link)", 0 },
    { "refuse_over", FX_OVER, 0, 0, 0, "over the size limit", 0 },
    { "refuse_read", FX_DOC, 0, EIO, 0, "read failed", EIO },
    { "refuse_short", FX_DOC, 0, 0, 1, "short read", 0 },
};


static void
test_refusal(const test_refusal_t *t, ngx_uint_t threaded)
{
    char  name[64];

    (void) snprintf(name, sizeof(name), "%s_%s", t->name,
                    threaded ? "thread" : "inline");
    setup_path(name, threaded, t->fx);
    fault_fstat = t->fault_fstat;
    fault_read = t->fault_read;
    fault_short = t->fault_short;

    (void) start_crawl();

#if (TEST_THREADED)
    if (threaded) {
        CHECK(error_lines() == 0, "refused before the task ran");
        run_task();
        CHECK(error_lines() == 0, "refused inside the task");
        complete_task();
    }
#endif

    CHECK(refused_with(t->why, t->err), "not exactly the refusal line");
    CHECK(ended_with("sitemap_failed"), "not ended sitemap_failed");
    CHECK(parse_calls == 0, "a refused document was parsed");
    CHECK(open_in_task == (threaded && TEST_THREADED),
          "open ran on the wrong side");
    CHECK(rearmed("interval"), "interval not re-armed");

    teardown();
}


/* ---- the thread path's lifecycle -------------------------------------- */

#if (TEST_THREADED)

/* A stop (lost lease) while the read is in flight only marks the crawl;
 * the completion ends it once, without parsing. */
static void
test_stop_in_flight(void)
{
    setup_path("stop_in_flight", 1, FX_DOC);
    (void) start_crawl();

    ngx_http_cache_turbo_crawl_unit_stop(&test_unit, "superseded");

    CHECK(test_unit.crawl != NULL && test_unit.crawl->stop
          && test_unit.crawl->reading,
          "a stop ended the crawl while the read is in flight");
    CHECK(end_lines() == 0, "ended while the read is in flight");

    run_task();
    complete_task();

    CHECK(ended_with("superseded"), "not ended superseded once");
    CHECK(parse_calls == 0, "a stopped crawl parsed");

    teardown();
}


/* Address-only walk of the timer tree (the node may be freed memory). */
static ngx_uint_t
tree_has(ngx_rbtree_node_t *n, ngx_rbtree_node_t *want)
{
    if (n == &test_timer_sentinel) {
        return 0;
    }

    return n == want || tree_has(n->left, want) || tree_has(n->right, want);
}


/* The in-flight watchdog: the timer is armed with the post, cancelable;
 * when it fires it logs one [alert] naming the sitemap and server and the
 * elapsed ms, and leaves reading, the crawl and the buffer alone. The real
 * completion then deletes the timer and finishes normally. */
static void
test_watchdog_in_flight(ngx_uint_t fire)
{
    ngx_event_t       *ev;
    ngx_rbtree_node_t *wd;
    ngx_uint_t         i, alerts;
    char               want[512];

    setup_path(fire ? "watchdog_fires" : "watchdog_quiet", 1, FX_DOC);
    (void) start_crawl();

    CHECK(posted_task != NULL && posted_task->event.timer_set
          && posted_task->event.cancelable,
          "the watchdog was not armed cancelable with the post");
    ev = &posted_task->event;
    wd = &ev->timer;

    run_task();

    if (fire) {
        ngx_current_msec += 61000;
        /* ngx_event_expire_timers removes the node and clears timer_set
         * before it calls the handler: mimic that, so the handler sees the
         * post-expiry state (no timer to delete). */
        ngx_del_timer(ev);
        CHECK(!ev->timer_set && !tree_has(ngx_event_timer_rbtree.root, wd),
              "the expired timer is still in the tree");
        ev->timedout = 1;
        ev->handler(ev);

        CHECK(!ev->timedout, "timedout not cleared");
        CHECK(test_unit.crawl != NULL && test_unit.crawl->reading,
              "the watchdog released the read in flight");
        CHECK(end_lines() == 0 && parse_calls == 0,
              "the watchdog finished the crawl");

        (void) snprintf(want, sizeof(want),
                        "cache_turbo: warm sitemap \"%s/sitemap.xml\" of "
                        "server \"warm.test\": threaded read still running "
                        "after 61000ms", test_dir);
        alerts = 0;
        for (i = 0; i < nlogs; i++) {
            alerts += (logs[i].level == NGX_LOG_ALERT
                       && strcmp(logs[i].text, want) == 0);
        }
        CHECK(alerts == 1 && logs_with("still running") == 1,
              "not exactly one watchdog alert");
    }

    complete_task();

    /* the crawl pool (and the event with it) is gone: look at the tree */
    CHECK(!tree_has(ngx_event_timer_rbtree.root, wd),
          "the completion left the watchdog armed");
    CHECK(ended_with("done") && parse_calls == 1, "not ended done");
    CHECK(fire || logs_with("still running") == 0,
          "a watchdog alert without a timeout");

    teardown();
}


/* Worker exit with the read in flight: the crawl is left to the task (the
 * thread pool finishes it before the process exits); if its completion
 * still runs, it ends aborted and never re-arms. */
static void
test_exit_in_flight(void)
{
    setup_path("exit_in_flight", 1, FX_DOC);
    (void) start_crawl();

    ngx_terminate = 1;
    ngx_http_cache_turbo_crawl_exit_process();

    CHECK(test_unit.crawl != NULL && test_unit.crawl->reading,
          "exit freed a crawl with a read in flight");
    CHECK(test_rec.owner == 0, "exit kept the lease");
    CHECK(end_lines() == 0, "ended while the read is in flight");

    run_task();
    complete_task();

    CHECK(ended_with("aborted"), "not ended aborted once");
    CHECK(parse_calls == 0, "an exiting crawl parsed");
    CHECK(!test_unit.timer.timer_set, "an exiting worker re-armed");

    teardown();
}


/* A graceful quit that starts while the read is in flight: the completion
 * ends aborted before it would log the read's refusal. */
static void
test_exiting_in_flight(void)
{
    setup_path("exiting_in_flight", 1, FX_MISSING);
    (void) start_crawl();

    run_task();
    ngx_exiting = 1;
    complete_task();

    CHECK(ended_with("aborted"), "not ended aborted once");
    CHECK(error_lines() == 0, "a refusal was logged while exiting");
    CHECK(parse_calls == 0, "an exiting crawl parsed");
    CHECK(!test_unit.timer.timer_set, "an exiting worker re-armed");

    teardown();
}


/* The lease is lost between the start crawl and its source step: the read
 * is never posted and the filesystem is never touched. */
static void
test_lease_lost_before_post(void)
{
    setup_path("lease_lost_before_post", 1, FX_DOC);

    test_crawler.beat.handler(&test_crawler.beat);
    CHECK(test_crawler.owner == 1, "not elected");
    lease_to_other();
    run_posted();

    CHECK(task_posts == 0 && task_allocs == 0, "a read task was posted");
    CHECK(open_calls == 0, "the filesystem was touched without the lease");
    CHECK(ended_with("superseded"), "not ended superseded");
    CHECK(!test_unit.timer.timer_set, "re-armed without the lease");

    teardown();
}


/* The lease is lost while the read is in flight and not regained. */
static void
test_lease_lost_in_flight(void)
{
    setup_path("lease_lost_in_flight", 1, FX_DOC);
    (void) start_crawl();

    lease_to_other();
    beat();
    CHECK(test_crawler.owner == 0, "lost lease not noticed");
    CHECK(test_unit.crawl != NULL && test_unit.crawl->stop,
          "the crawl in flight is not marked stopped");

    run_task();
    complete_task();

    CHECK(ended_with("superseded"), "not ended superseded");
    CHECK(parse_calls == 0, "a superseded crawl parsed");
    CHECK(!test_unit.timer.timer_set, "re-armed without the lease");

    teardown();
}


/* Lost and taken back while the read is in flight: the completion ends the
 * stopped crawl and re-arms as a takeover. */
static void
test_lease_regained_in_flight(void)
{
    setup_path("lease_regained_in_flight", 1, FX_DOC);
    (void) start_crawl();

    lease_to_other();
    beat();
    other_lease_expires();
    beat();
    CHECK(test_crawler.owner == 1, "lease not regained");
    CHECK(test_unit.crawl != NULL && test_unit.crawl->reading,
          "the read in flight did not survive the regain");
    CHECK(!test_unit.timer.timer_set, "armed a busy unit");

    run_task();
    complete_task();

    CHECK(ended_with("superseded"), "not ended superseded");
    CHECK(rearmed("takeover"), "not re-armed as a takeover");

    teardown();
}


/* A failed post (queue overflow) reads inline with today's size + 1 pool
 * buffer; the disarmed cleanup never frees it. */
static void
test_post_fails_inline(void)
{
    setup_path("post_fails_inline", 1, FX_DOC);
    post_rc = NGX_ERROR;

    (void) start_crawl();

    CHECK(task_posts == 1, "no post attempted");
    CHECK(open_calls == 1 && open_in_task == 0, "not read inline");
    CHECK(parse_calls == 1 && parse_equal, "parse did not see the document");
    CHECK(!parse_large, "the inline read used a large buffer");
    CHECK(post_buf == NULL && alloc_calls == 0,
          "a read buffer was allocated for the failed post");
    CHECK(ended_with("done"), "not ended done");
    CHECK(error_lines() == 0, "an error was logged");

    teardown();
}


/* The thread's buffer allocation fails: the read stops before it reads,
 * the thread logs nothing, and the completion logs the inline read's own
 * out of memory line and ends nomem. */
static void
test_thread_alloc_fails(void)
{
    setup_path("thread_alloc_fails", 1, FX_DOC);
    alloc_fail = 1;

    (void) start_crawl();
    run_task();

    check_thread_alloc();
    CHECK(read_calls == 0, "read without a buffer");
    CHECK(error_lines() == 0, "refused inside the task");

    complete_task();

    CHECK(logs_with("cache_turbo: warm crawl of \"sitemap.xml\" for server "
                    "\"warm.test\": out of memory") == 1
          && error_lines() == 1,
          "not exactly one out of memory line");
    CHECK(ended_with("nomem"), "not ended nomem");
    CHECK(parse_calls == 0, "parsed without a buffer");

    teardown();
}


/* A failed post, then a refusal after the inline read allocated its pool
 * buffer: the disarmed cleanup leaves that buffer to the pool. */
static void
test_post_fails_refused(void)
{
    setup_path("post_fails_refused", 1, FX_DOC);
    post_rc = NGX_ERROR;
    fault_short = 1;

    (void) start_crawl();

    CHECK(task_posts == 1, "no post attempted");
    CHECK(open_calls == 1 && open_in_task == 0, "not read inline");
    CHECK(alloc_calls == 0, "a read buffer was malloc'd for the failed post");
    CHECK(refused_with("short read", 0), "not exactly the refusal line");
    CHECK(ended_with("sitemap_failed"), "not ended sitemap_failed");

    teardown();
}


/* A failed task allocation is out of memory, before any open. */
static void
test_task_alloc_fails(void)
{
    setup_path("task_alloc_fails", 1, FX_DOC);
    task_alloc_fail = 1;

    (void) start_crawl();

    CHECK(task_allocs == 1 && task_posts == 0, "no task allocation attempted");
    CHECK(open_calls == 0, "opened without a task");
    CHECK(logs_with("cache_turbo: warm crawl of \"sitemap.xml\" for server "
                    "\"warm.test\": out of memory") == 1
          && error_lines() == 1,
          "not exactly one out of memory line");
    CHECK(ended_with("nomem"), "not ended nomem");

    teardown();
}

#endif


int
main(void)
{
    ngx_uint_t  i;

    test_log.log_level = NGX_LOG_NOTICE;
    test_cycle.log = &test_log;
    ngx_cycle = &test_cycle;
    ngx_pagesize = (ngx_uint_t) getpagesize();

#if (TEST_THREADED) || defined(TEST_HEAD_BASELINE)
    test_off_loop();
#endif
    test_delivers_inline();
    test_boundary("boundary_empty_inline", 0, FX_EMPTY);
    test_boundary("boundary_max_inline", 0, FX_MAX);

    for (i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
        test_refusal(&refusals[i], 0);
    }

#if (TEST_THREADED)
    test_boundary("boundary_empty_thread", 1, FX_EMPTY);
    test_boundary("boundary_max_thread", 1, FX_MAX);
    test_stop_during_parse(0);
    test_stop_during_parse(1);
    test_parse_context_alloc_fails();

    for (i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
        test_refusal(&refusals[i], 1);
    }

    test_stop_in_flight();
    test_watchdog_in_flight(0);
    test_watchdog_in_flight(1);
    test_exit_in_flight();
    test_exiting_in_flight();
    test_lease_lost_before_post();
    test_lease_lost_in_flight();
    test_lease_regained_in_flight();
    test_post_fails_inline();
    test_post_fails_refused();
    test_task_alloc_fails();
    test_thread_alloc_fails();
#endif

    if (failures != 0) {
        (void) fprintf(stderr, "test_crawl_read: %d of %d checks FAILED\n",
                       failures, checks);
        return 1;
    }

    (void) printf("test_crawl_read: %d checks passed\n", checks);
    return 0;
}
