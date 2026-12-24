/*
 * Refresh slots of cache_turbo_background_update_max: the production
 * bg_owners[] functions, sliced from shm.c by extract_bg_slots.sh.
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef uintptr_t      ngx_uint_t;
typedef intptr_t       ngx_int_t;
typedef volatile uintptr_t ngx_atomic_t;
typedef pid_t          ngx_pid_t;

#define NGX_OK         0
#define NGX_DECLINED  -5
#define NGX_ESRCH      ESRCH
#define ngx_errno      errno
#define ngx_memzero(p, n)  memset(p, 0, n)

static ngx_pid_t   ngx_pid;
static ngx_int_t   ngx_process_slot;
static time_t      test_now = 1000;
#define ngx_time()     test_now

static int  lock_depth;
typedef struct { int unused; } ngx_shmtx_t;
#define ngx_shmtx_lock(m)    ((void) (m), lock_depth++)
#define ngx_shmtx_unlock(m)  ((void) (m), lock_depth--)

typedef struct ngx_list_part_s  ngx_list_part_t;
struct ngx_list_part_s {
    void             *elts;
    ngx_uint_t        nelts;
    ngx_list_part_t  *next;
};
typedef struct {
    struct { ngx_list_part_t part; } shared_memory;
} ngx_cycle_t;
typedef struct {
    void  *data;
    void  *tag;
    int  (*init)(void);
} ngx_shm_zone_t;

static int  ngx_http_cache_turbo_module;
static int ngx_http_cache_turbo_shm_init_zone(void) { return 0; }

#include "generated_bg_types.inc"

typedef struct {
    ngx_atomic_t                     bg_inflight;
    ngx_http_cache_turbo_bg_owner_t  bg_owners[NGX_HTTP_CACHE_TURBO_BG_OWNERS];
    time_t                           bg_reaped;
} ngx_http_cache_turbo_shctx_t;

typedef struct {
    ngx_http_cache_turbo_shctx_t  *sh;
    ngx_shmtx_t                    mutex;
} ngx_http_cache_turbo_zone_t;

#define ngx_http_cache_turbo_zone_sh(z)     ((z)->sh)
#define ngx_http_cache_turbo_zone_mutex(z)  (&(z)->mutex)

#include "generated_bg_slots.inc"

static int  checks, failed;

#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failed++;                                                        \
            (void) fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,   \
                           #cond);                                           \
        }                                                                    \
    } while (0)

static ngx_http_cache_turbo_shctx_t  sh;
static ngx_http_cache_turbo_zone_t   zone = { &sh, { 0 } };

static void
as_worker(ngx_pid_t pid, ngx_int_t slot)
{
    ngx_pid = pid;
    ngx_process_slot = slot;
}

static void
reset(void)
{
    memset(&sh, 0, sizeof(sh));
    test_now++;
    as_worker(getpid(), 0);
}

/* A pid that no process has: a child that has exited and been waited for. */
static ngx_pid_t
dead_pid(void)
{
    pid_t  pid;

    pid = fork();
    if (pid == 0) {
        _exit(0);
    }
    if (pid < 0 || waitpid(pid, NULL, 0) != pid) {
        perror("dead_pid");
        _exit(1);
    }
    return pid;
}

static ngx_int_t
acquire(ngx_uint_t max)
{
    return ngx_http_cache_turbo_shm_bg_acquire(&zone, max);
}

static void
release(void)
{
    ngx_http_cache_turbo_shm_bg_release(&zone);
}

static void
test_cap_boundary(void)
{
    reset();
    CHECK(acquire(2) == NGX_OK);
    CHECK(acquire(2) == NGX_OK);
    CHECK(acquire(2) == NGX_DECLINED);
    CHECK(sh.bg_inflight == 2);
    CHECK(ngx_http_cache_turbo_shm_bg_full(&zone, 2));
    CHECK(!ngx_http_cache_turbo_shm_bg_full(&zone, 3));
    release();
    CHECK(sh.bg_inflight == 1);
    CHECK(acquire(2) == NGX_OK);
    CHECK(sh.bg_inflight == 2);
}

static void
test_release_only_own_slots(void)
{
    reset();
    CHECK(acquire(4) == NGX_OK);
    release();
    release();                       /* one too many: nothing to give back */
    CHECK(sh.bg_inflight == 0);
    CHECK(sh.bg_owners[0].count == 0);

    CHECK(acquire(4) == NGX_OK);
    as_worker(getppid(), 1);
    release();                       /* another worker holds nothing */
    CHECK(sh.bg_inflight == 1);
}

static void
test_own_entry_after_a_gap(void)
{
    reset();
    as_worker(getppid(), 1);
    CHECK(acquire(4) == NGX_OK);     /* entry 0 */
    as_worker(getpid(), 0);
    CHECK(acquire(4) == NGX_OK);     /* entry 1 */
    as_worker(getppid(), 1);
    release();                       /* entry 0 is free again */
    as_worker(getpid(), 0);
    CHECK(acquire(4) == NGX_OK);
    CHECK(sh.bg_owners[0].count == 0);
    CHECK(sh.bg_owners[1].count == 2);
}

static void
test_dead_worker_reaped_at_the_cap(void)
{
    ngx_pid_t  dead;

    dead = dead_pid();
    reset();
    as_worker(dead, 1);
    CHECK(acquire(1) == NGX_OK);
    as_worker(getpid(), 0);
    CHECK(acquire(1) == NGX_OK);
    CHECK(sh.bg_inflight == 1);
    CHECK(sh.bg_owners[0].pid == getpid());
}

static void
test_live_worker_kept(void)
{
    reset();
    as_worker(getppid(), 1);
    CHECK(acquire(1) == NGX_OK);
    as_worker(getpid(), 0);
    CHECK(acquire(1) == NGX_DECLINED);
    CHECK(sh.bg_inflight == 1);
}

static void
test_reap_once_a_second(void)
{
    ngx_pid_t  dead;

    dead = dead_pid();
    reset();
    as_worker(getppid(), 1);
    CHECK(acquire(1) == NGX_OK);
    as_worker(getpid(), 0);
    CHECK(acquire(1) == NGX_DECLINED);   /* looked, owner alive */
    sh.bg_owners[0].pid = dead;
    CHECK(acquire(1) == NGX_DECLINED);   /* same second: no second look */
    test_now++;
    CHECK(acquire(1) == NGX_OK);
    CHECK(sh.bg_inflight == 1);
}

static void
fill_table(ngx_pid_t pid)
{
    ngx_uint_t  i;

    for (i = 0; i < NGX_HTTP_CACHE_TURBO_BG_OWNERS; i++) {
        sh.bg_owners[i].pid = pid;
        sh.bg_owners[i].process = (int32_t) i;
        sh.bg_owners[i].count = 1;
    }
    sh.bg_inflight = NGX_HTTP_CACHE_TURBO_BG_OWNERS;
}

/* 128 live owners: refused below the cap, and one look a second. */
static void
test_table_full(void)
{
    ngx_pid_t  dead;

    dead = dead_pid();
    reset();
    fill_table(getppid());
    CHECK(acquire(1000) == NGX_DECLINED);
    CHECK(sh.bg_reaped == test_now);
    CHECK(sh.bg_inflight == NGX_HTTP_CACHE_TURBO_BG_OWNERS);
    sh.bg_owners[7].pid = dead;
    CHECK(acquire(1000) == NGX_DECLINED);   /* same second: no second look */
    CHECK(sh.bg_owners[7].count == 1);
    test_now++;
    CHECK(acquire(1000) == NGX_OK);
    CHECK(sh.bg_owners[7].pid == getpid());
    CHECK(sh.bg_inflight == NGX_HTTP_CACHE_TURBO_BG_OWNERS);
    as_worker(getppid(), 1);                /* has an entry already */
    CHECK(acquire(1000) == NGX_OK);
}

static void
test_table_of_dead_owners_below_the_cap(void)
{
    ngx_pid_t  dead;

    dead = dead_pid();
    reset();
    fill_table(dead);
    CHECK(acquire(1000) == NGX_OK);
    CHECK(sh.bg_inflight == 1);
    CHECK(sh.bg_owners[0].pid == getpid());
}

static void
test_init_process_frees_its_slot(void)
{
    ngx_cycle_t                    cycle;
    ngx_list_part_t                second;
    ngx_shm_zone_t                 first_zones[1], second_zones[1];
    static ngx_http_cache_turbo_shctx_t  other_sh;
    static ngx_http_cache_turbo_zone_t   other = { &other_sh, { 0 } };

    reset();
    as_worker(500001, 3);                /* the dead worker of slot 3 */
    CHECK(acquire(8) == NGX_OK);
    CHECK(acquire(8) == NGX_OK);
    as_worker(500002, 4);                /* another worker */
    CHECK(acquire(8) == NGX_OK);
    memset(&other_sh, 0, sizeof(other_sh));
    other_sh.bg_owners[0].count = 1;     /* a zone of another module */
    other_sh.bg_owners[0].process = 3;

    /* our zone is in the second part of the list */
    first_zones[0].data = &other;
    first_zones[0].tag = NULL;
    first_zones[0].init = ngx_http_cache_turbo_shm_init_zone;
    second_zones[0].data = &zone;
    second_zones[0].tag = &ngx_http_cache_turbo_module;
    second_zones[0].init = ngx_http_cache_turbo_shm_init_zone;
    second.elts = second_zones;
    second.nelts = 1;
    second.next = NULL;
    cycle.shared_memory.part.elts = first_zones;
    cycle.shared_memory.part.nelts = 1;
    cycle.shared_memory.part.next = &second;

    as_worker(500003, 3);
    ngx_http_cache_turbo_shm_bg_init_process(&cycle);
    CHECK(sh.bg_inflight == 1);
    CHECK(sh.bg_owners[1].count == 1);
    CHECK(other_sh.bg_owners[0].count == 1);
}

int
main(void)
{
    test_cap_boundary();
    test_release_only_own_slots();
    test_own_entry_after_a_gap();
    test_dead_worker_reaped_at_the_cap();
    test_live_worker_kept();
    test_reap_once_a_second();
    test_table_full();
    test_table_of_dead_owners_below_the_cap();
    test_init_process_frees_its_slot();
    CHECK(lock_depth == 0);

    (void) printf("%d checks, %d failed\n", checks, failed);
    return failed != 0;
}
