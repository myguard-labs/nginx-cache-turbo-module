/* Minimal nginx/module surface for extracted terminal-error compositions. */
#ifndef NGX_CACHE_TURBO_UNIT_SHIM_ERROR_HELPERS_H
#define NGX_CACHE_TURBO_UNIT_SHIM_ERROR_HELPERS_H

#include <inttypes.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

typedef intptr_t       ngx_int_t;
typedef uintptr_t      ngx_uint_t;
typedef uintptr_t      ngx_msec_t;
typedef unsigned char  u_char;

#define NGX_OK                           0
#define NGX_ERROR                       -1
#define NGX_AGAIN                       -2
#define NGX_DONE                        -4
#define NGX_DECLINED                    -5
#define NGX_LOG_ERR                      3
#define NGX_LOG_INFO                     6
#define NGX_ETIMEDOUT                  110
#define NGX_HTTP_OK                    200
#define NGX_HTTP_FORBIDDEN             403
#define NGX_HTTP_INTERNAL_SERVER_ERROR 500
#define CR                              '\r'
#define LF                              '\n'

#define ngx_memcpy  memcpy
#define ngx_memcmp(s1, s2, n)  memcmp(s1, s2, n)
#define ngx_inline  inline
#define ngx_log_debug0(level, log, err, msg) ((void) 0)
#define ngx_str_null(s) do { (s)->len = 0; (s)->data = NULL; } while (0)
#define ngx_strncmp(s1, s2, n) \
    strncmp((const char *) (s1), (const char *) (s2), (n))

typedef struct {
    size_t   len;
    u_char  *data;
} ngx_str_t;

typedef struct ngx_pool_s {
    ngx_uint_t  token;
    void       *log;
} ngx_pool_t;

typedef struct ngx_event_s ngx_event_t;
typedef struct ngx_connection_s ngx_connection_t;

struct ngx_event_s {
    void       *data;
    void      (*handler)(ngx_event_t *ev);
    unsigned    timedout:1;
    unsigned    timer_set:1;
    /* TODO-UNLINK-REPLY-WINDOW: read_sscan's suspension takes the read event
     * off the poller, which needs `active` and ngx_del_event below.
     * ⚠ LOAD-BEARING, not padding. test_redis_sscan_suspension_disarms_
     * connection overrides the parse_scan stub's cursor (ngx_test_redis_parse_
     * cursor) so a page really does suspend, and ASSERTS this bit is cleared on
     * every exit from that block. Deleting it does not merely shrink the mock;
     * it voids the only deterministic control for the disarm. */
    unsigned    active:1;
    /* GRIND-C7 (re-arm): nginx's readiness bit. LOAD-BEARING -- it is the
     * second half of ngx_handle_read_event's `!active && !ready` gate, and a
     * shim without it cannot tell a genuine re-registration from a no-op. */
    unsigned    ready:1;
};

struct ngx_connection_s {
    void         *log;
    void         *data;
    ngx_event_t  *read;
    ngx_event_t  *write;
    ssize_t     (*send)(ngx_connection_t *c, u_char *buf, size_t size);
    ssize_t     (*recv)(ngx_connection_t *c, u_char *buf, size_t size);
};

typedef struct {
    u_char  *pos;
    u_char  *last;
} ngx_buf_t;

/* CT-SCANDEL-TERMINATE-LEAK: `main` and `count` model the reference park.
 * scan_del does r->main->count++ to keep the request alive for the walk's own
 * finalize, and whether that park happens is one of the values separating the
 * registration's three exits -- a refused or unwound walk must NOT park. In
 * nginx `main` points at the main request (r itself for a non-subrequest),
 * which is what init_request sets up. */
typedef struct ngx_http_request_s ngx_http_request_t;
struct ngx_http_request_s {
    ngx_connection_t    *connection;
    ngx_pool_t          *pool;
    ngx_http_request_t  *main;
    unsigned             count:16;
    /* CT-STATS-OUTCOMES-L2: a parked GET installs the parked handler here;
     * the get-launcher tests assert it only on the launched path. */
    void               (*write_event_handler)(ngx_http_request_t *r);
};

typedef struct {
    int  token;
} ngx_addr_t;

/* CT-SSCAN-TERMINATE-LEAK: the r->pool cleanup record. redis_sscan registers
 * one holding walk_detach, and op_done cancels it by neutralizing the handler
 * -- so the shim needs the real field shape for both the extracted detach and
 * the extracted op_done to compile and behave identically. */
typedef struct ngx_pool_cleanup_s  ngx_pool_cleanup_t;
struct ngx_pool_cleanup_s {
    void  (*handler)(void *data);
    void   *data;
};

/* Minimal stand-in for nginx's ngx_peer_connection_t. sscan_advance reads the
 * op's connection through op->peer.connection rather than through an event, so
 * the mock op needs the same shape for the extracted function to compile. */
typedef struct {
    ngx_connection_t  *connection;
} ngx_peer_connection_t;

/* CT-STATS-VHOST-BACKEND: the vhost counters the extracted l2_account helpers
 * bump, and the L2 failure-reason enum + first-wins setter the extracted
 * terminal paths tag. ALL of it is mirrored VERBATIM from the real headers and
 * drift-checked by extract_error_helpers.sh (a renumbered reason, an added
 * counter or a changed first-wins rule fails the extraction). ngx_atomic_t and
 * the add are the single-threaded stand-ins for nginx's ngx_atomic_*. */
typedef volatile ngx_uint_t  ngx_atomic_t;
#define ngx_atomic_fetch_add(p, add)  __sync_fetch_and_add(p, add)

typedef struct {
    ngx_atomic_t             connect;
    ngx_atomic_t             timeout;
    ngx_atomic_t             protocol;
    ngx_atomic_t             auth_tls;
    ngx_atomic_t             backoff;
    ngx_atomic_t             other;
} ngx_http_cache_turbo_vhost_backend_t;

#define NGX_HTTP_CACHE_TURBO_REACH_QUEUE      4

typedef struct {
    ngx_uint_t               seconds;
    uint32_t                 suppressed;
    uint32_t                 generation;
    u_char                   kind;
    u_char                   reason;
} ngx_http_cache_turbo_reach_event_t;

typedef struct {
    ngx_atomic_t             outage;
    ngx_atomic_t             logged;
    ngx_msec_t               started;
    pthread_mutex_t          writer;
    pthread_mutex_t          drain;
    ngx_atomic_t             head;
    ngx_atomic_t             tail;
    ngx_uint_t               recovery_reserved;
    ngx_http_cache_turbo_reach_event_t queue[NGX_HTTP_CACHE_TURBO_REACH_QUEUE];
} ngx_http_cache_turbo_vhost_reach_t;

#define NGX_HTTP_CACHE_TURBO_REACH_REDIS      0
#define NGX_HTTP_CACHE_TURBO_REACH_MEMCACHED  1
#define NGX_HTTP_CACHE_TURBO_REACH_ORIGIN     2
#define NGX_HTTP_CACHE_TURBO_REACH_BACKENDS   3
#define NGX_HTTP_CACHE_TURBO_REACH_TRANSPORT  7

typedef struct {
    ngx_str_t                identity;
    ngx_atomic_t             hits;
    ngx_atomic_t             misses;
    ngx_atomic_t             origin_transport;
    ngx_atomic_t             origin_http_5xx;
    ngx_http_cache_turbo_vhost_backend_t redis;
    ngx_http_cache_turbo_vhost_backend_t memcached;
    ngx_http_cache_turbo_vhost_reach_t reach[NGX_HTTP_CACHE_TURBO_REACH_BACKENDS];
    /* HG-FOR-HOST-ANOMALY: lifetime count of new L1 key nodes created by
     * requests bound to this vhost; moves with the zone key_nodes_created at
     * the same lru_insert_new() funnel. Creations without a binding move the
     * zone counter only, so the per-vhost sum is <= the zone counter. */
    ngx_atomic_t             key_nodes_created;
} ngx_http_cache_turbo_vhost_slot_t;

enum {
    NGX_HTTP_CACHE_TURBO_L2_REASON_NONE = 0,
    NGX_HTTP_CACHE_TURBO_L2_REASON_CONNECT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_TIMEOUT,
    NGX_HTTP_CACHE_TURBO_L2_REASON_PROTOCOL,
    NGX_HTTP_CACHE_TURBO_L2_REASON_AUTH_TLS,
    NGX_HTTP_CACHE_TURBO_L2_REASON_BACKOFF,
    NGX_HTTP_CACHE_TURBO_L2_REASON_OTHER
};
#define ngx_http_cache_turbo_l2_reason(op, why)                               \
    do {                                                                      \
        if ((op)->reason == 0) {                                              \
            (op)->reason = (why) & 7u;                                        \
        }                                                                     \
    } while (0)

typedef struct {
    ngx_addr_t  redis_addr;
    ngx_msec_t  redis_connect_backoff;
    /* TODO-REDIS-PAGINATION: read_sscan carries the SCAN walk's wall-clock
     * ceiling. Left 0 by init_redis, which disables it -- these unit tests
     * exercise the reader's terminal paths, not the deadline (that has its own
     * runtime test, test_scan_walk_deadline_reports_incomplete). */
    ngx_msec_t  redis_scan_deadline;
    /* CT-SCANDEL-TERMINATE-LEAK: the three settings the extracted scan_del
     * reads on its way to the registration. redis_prefix is LOAD-BEARING: an
     * empty one is refused up front (it would be SCAN MATCH * over a possibly
     * shared keyspace), so a test that leaves it zeroed never reaches the
     * cleanup registration at all and asserts nothing. */
    ngx_uint_t  redis_enable;
    ngx_str_t   redis_prefix;
    ngx_msec_t  redis_timeout;
    /* CT-STATS-OUTCOMES-L2: redis_get sizes its reply ceiling from it. */
    size_t      max_size;
} ngx_http_cache_turbo_loc_conf_t;

/* CT-STATS-OUTCOMES-L2: the extracted l2_account bodies hand a failed
 * is_store op's reason to the zone helper in shm.c (BACKOFF ->
 * l2_backoff_skips, any other reason -> l2_store_errors). The zone is not
 * mirrored here, so this stand-in records each call: how many arrived and
 * the last reason, which is what a test of l2_account's routing and its
 * accounted latch needs. */
static ngx_uint_t  ngx_test_l2_store_failed_calls;
static ngx_uint_t  ngx_test_l2_store_failed_reason;

static void
ngx_http_cache_turbo_shm_l2_store_failed(
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_uint_t reason)
{
    (void) clcf;
    ngx_test_l2_store_failed_calls++;
    ngx_test_l2_store_failed_reason = reason;
}

/* CT-STATS-REACHABILITY-LOG: the reachability state machine and its records
 * live in shm.c (unit-tested by test_backend_outage_log); l2_account only
 * hands it the op's terminal outcome. This stand-in records each call so the
 * l2 tests pin that hand-off: once per accounted op with a slot, on the op's
 * own slot and backend, with the op's reason and its clean (proven) bit. */
static ngx_uint_t                          ngx_test_reach_calls;
static ngx_uint_t                          ngx_test_reach_backend;
static ngx_uint_t                          ngx_test_reach_reason;
static ngx_uint_t                          ngx_test_reach_proven;
static ngx_http_cache_turbo_vhost_slot_t  *ngx_test_reach_slot;

static void
ngx_http_cache_turbo_vhost_reach(ngx_http_cache_turbo_loc_conf_t *clcf,
    ngx_http_cache_turbo_vhost_slot_t *slot, ngx_uint_t backend,
    ngx_uint_t reason, ngx_uint_t proven)
{
    (void) clcf;
    ngx_test_reach_calls++;
    ngx_test_reach_backend = backend;
    ngx_test_reach_reason = reason;
    ngx_test_reach_proven = proven;
    ngx_test_reach_slot = slot;
}

/* CT-SSCAN-TERMINATE-LEAK: the tagpurge names its zone only as a pointer, and
 * nothing on the completion paths under test dereferences it. An opaque type
 * keeps the real struct out of this shim without a hand-copy that could drift. */
typedef struct ngx_http_cache_turbo_zone_s  ngx_http_cache_turbo_zone_t;

typedef struct {
    ngx_int_t   l2_result;
    ngx_uint_t  l2_done;
    u_char     *l2_blob;
    size_t      l2_blob_len;
    ngx_int_t   lock_result;
    ngx_uint_t  lock_done;
    /* CT-STATS-OUTCOMES-L2: the GET launchers bind the op to this digest and
     * report a launch that did not happen through the two bits below. Both
     * bits are EXERCISED: the launcher tests assert each decline sets exactly
     * the one the access phase must count. */
    u_char      key_hash[32];
    unsigned    l2_backoff_skipped:1;
    unsigned    l2_launch_failed:1;
} ngx_http_cache_turbo_ctx_t;

typedef struct {
    ngx_http_cache_turbo_loc_conf_t  *clcf;
    ngx_http_request_t               *request;
    ngx_http_cache_turbo_ctx_t       *ctx;
    ngx_buf_t                        *send;
    ngx_msec_t                        timeout;
    void                            (*read_handler)(ngx_event_t *ev);
    u_char                            recv[128];
    size_t                            recv_len;
    unsigned                          clean:1;
    unsigned                          unconnected:1;
    /* CT-STATS-VHOST-BACKEND: mirrors the shipped op's reason/accounted/vhost. */
    unsigned                          reason:3;
    unsigned                          incomplete_reply:1;
    unsigned                          accounted:1;
    /* CT-STATS-OUTCOMES-L2: mirrors the shipped op's SET-issue flag. */
    unsigned                          is_store:1;
    unsigned                          is_add:1;
    unsigned                          is_cas:1;
    unsigned                          retire:1, versioned:1, drain_failed:1;
    ngx_str_t                         expected;
    void                            (*drain_cb)(void *, ngx_int_t);
    void                             *drain_data;
    ngx_http_cache_turbo_vhost_slot_t *vhost;
    /* GET-WRONG-KEY: the digest get_finish binds the value to. EXERCISED --
     * the envelope tests set it and assert the strip outcome. */
    u_char                            key_hash[32];
    /* CT-STATS-OUTCOMES-L2: what the extracted memcached_get fills in before
     * its connect; present so it compiles against the mock op unchanged. */
    ngx_pool_t                       *pool;
    u_char                           *rbuf;
    size_t                            rlen;
    size_t                            rcap;
    ngx_str_t                         key;
    ngx_str_t                         marker;
    time_t                            exptime;
    ngx_peer_connection_t             peer;
    ngx_pool_cleanup_t               *req_cln;
} ngx_http_cache_turbo_mc_op_t;

#define NGX_HTTP_CACHE_TURBO_BLOB_HDR_WIRE 92
typedef struct {
    size_t headers_len;
    size_t body_len;
} ngx_http_cache_turbo_blob_hdr_t;

static ngx_int_t ngx_test_mc_parse_result;
static size_t ngx_test_mc_value_offset;
static ngx_int_t ngx_test_blob_result;
static ngx_http_cache_turbo_blob_hdr_t ngx_test_marker_header;

static ngx_int_t
ngx_http_cache_turbo_mc_parse(ngx_http_cache_turbo_mc_op_t *op,
    u_char **value, size_t *len, size_t *consumed)
{
    if (ngx_test_mc_parse_result == NGX_OK) {
        *value = op->rbuf + ngx_test_mc_value_offset;
        *len = op->rlen - ngx_test_mc_value_offset;
        *consumed = op->rlen;
    }
    return ngx_test_mc_parse_result;
}

/* Marker decisions depend on the result of generic blob validation. */
static ngx_int_t
ngx_http_cache_turbo_blob_validate(const u_char *blob, size_t len,
    ngx_http_cache_turbo_blob_hdr_t *out, const u_char **hdr_block,
    const u_char **body, ngx_pool_t *pool, void *refs_out, void *refs_buf,
    ngx_uint_t refs_cap)
{
    (void) blob; (void) len; (void) hdr_block; (void) body;
    (void) pool; (void) refs_out; (void) refs_buf; (void) refs_cap;
    *out = ngx_test_marker_header;
    return ngx_test_blob_result;
}

typedef struct ngx_http_cache_turbo_redis_walk_s {
    ngx_int_t   status;
    ngx_uint_t  pages;
    ngx_uint_t  deadline;
    ngx_uint_t  blocks;
} ngx_http_cache_turbo_redis_walk_t;

typedef ngx_int_t (*ngx_http_cache_turbo_redis_members_pt)(
    ngx_http_request_t *r, void *data, ngx_str_t *members,
    ngx_uint_t nmembers, const ngx_http_cache_turbo_redis_walk_t *walk);

typedef struct {
    ngx_peer_connection_t                  peer;
    ngx_http_cache_turbo_loc_conf_t       *clcf;
    ngx_http_request_t                    *request;
    ngx_http_cache_turbo_ctx_t            *ctx;
    ngx_http_cache_turbo_redis_members_pt  members_cb;
    void                                  *members_data;
    ngx_pool_t                            *pool;
    ngx_pool_t                            *rpool;
    ngx_uint_t                             expected_replies;
    ngx_int_t                              scan_status;
    ngx_uint_t                             scan_pages;
    ngx_uint_t                             scan_deadline_hit;
    u_char                                *rbuf;
    size_t                                 rlen;
    u_char                                 recv[128];
    size_t                                 recv_len;
    unsigned                               clean:1;
    unsigned                               unconnected:1;
    unsigned                               is_scan:1;
    unsigned                               is_lock:1;
    /* CT-STATS-VHOST-BACKEND: mirrors the shipped op's reason/accounted/vhost. */
    unsigned                               reason:3;
    unsigned                               incomplete_reply:1;
    unsigned                               accounted:1;
    /* CT-STATS-OUTCOMES-L2: mirrors the shipped op's SET-issue flag. */
    unsigned                               is_store:1;
    ngx_http_cache_turbo_vhost_slot_t     *vhost;
    /* TODO-REDIS-PAGINATION: read_sscan's per-page rotation state. The stubbed
     * parse_scan always yields cursor "0", so the rotation branch is never
     * TAKEN here -- these fields exist so it still COMPILES against the mock
     * op, exactly as the real reader does against the real one. */
    ngx_buf_t                             *send;
    ngx_buf_t                             *command;
    ngx_str_t                              sscan_key;
    ngx_msec_t                             scan_start;
    /* CT-SCANDEL-TERMINATE-LEAK: the connect timeout op_create copies from the
     * location config. Present so the extracted entry path compiles unchanged;
     * nothing under test reads it back. */
    ngx_msec_t                             timeout;
    size_t                                 rcap;
    size_t                                 reply_max;
    size_t                                 frame_off;
    ngx_uint_t                             frame_depth;
    /* TODO-UNLINK-REPLY-WINDOW: the awaited-reply completion on a drained op,
     * and the SSCAN walk's suspend/resume state. They exist so the extracted
     * readers compile against the mock op exactly as they do against the real
     * one, which is what keeps this shim from silently drifting into testing a
     * different function than the one that ships.
     * ⚠ Unlike the rotation fields above, `suspended`, `resume_doomed` and
     * `resume_cursor_buf` are EXERCISED: the suspension test overrides the
     * parse_scan stub's cursor so a page genuinely suspends, and asserts on
     * them for both the normal and the oversized-cursor exit. */
    void                                 (*drain_cb)(void *, ngx_int_t);
    void                                  *drain_data;
    unsigned                               drain_done:1;
    unsigned                               drain_failed:1;
    unsigned                               drain_integers:1, drain_set:1, drain_retire:1;
    unsigned                               suspended:1;
    unsigned                               resume_doomed:1;
    /* CT-SSCAN-TERMINATE-LEAK: the request-teardown detach state. EXERCISED --
     * the detach test drives walk_detach through both its suspended and its
     * unsuspended exit and asserts on both fields. */
    unsigned                               detached:1;
    ngx_pool_cleanup_t                    *req_cln;
    ngx_str_t                              resume_cursor;
    u_char                                 resume_cursor_buf[64];
    /* GET-WRONG-KEY: the digest get_finish binds the value to. EXERCISED --
     * the envelope tests set it and assert the strip outcome. */
    u_char                                 key_hash[32];
} ngx_http_cache_turbo_redis_op_t;

/* Matching the real file's file-scope "page delivery on the stack" pointer. */
static ngx_http_cache_turbo_redis_op_t  *ngx_http_cache_turbo_redis_delivering;

extern ngx_uint_t  ngx_test_log_calls;
extern ngx_int_t   ngx_test_log_level;
extern ngx_uint_t  ngx_test_log_errno;
extern void       *ngx_test_log;
extern const char *ngx_test_log_format;
extern ngx_uint_t  ngx_test_send_json_calls;
extern ngx_http_request_t *ngx_test_send_json_request;
extern ngx_uint_t  ngx_test_send_json_status;
extern ngx_str_t   ngx_test_send_json_body;
extern ngx_int_t   ngx_test_send_json_result;
extern ngx_uint_t  ngx_test_mc_arm_calls;
extern ngx_addr_t *ngx_test_mc_arm_addr;
extern ngx_msec_t  ngx_test_mc_arm_delay;
extern ngx_uint_t  ngx_test_mc_clear_calls;
extern ngx_uint_t  ngx_test_mc_done_calls;
extern ngx_http_cache_turbo_mc_op_t *ngx_test_mc_done_op;
extern ngx_uint_t  ngx_test_redis_arm_calls;
extern ngx_addr_t *ngx_test_redis_arm_addr;
extern ngx_msec_t  ngx_test_redis_arm_delay;
extern ngx_uint_t  ngx_test_redis_clear_calls;
extern ngx_uint_t  ngx_test_redis_done_calls;
extern ngx_http_cache_turbo_redis_op_t *ngx_test_redis_done_op;
extern ngx_uint_t  ngx_test_phase_calls;
extern ngx_uint_t  ngx_test_unpark_calls;
/* CT-RESUME-FINALIZE-UAF: resume call order, one letter per call
 * (U unpark, R run_phases, F finalize, P run_posted_requests). The posted
 * requests must run LAST: they may free r. */
extern char        ngx_test_resume_seq[16];
extern ngx_uint_t  ngx_test_resume_seq_len;
extern ngx_uint_t  ngx_test_posted_calls;
extern ngx_uint_t  ngx_test_finalize_calls;
extern ngx_http_request_t *ngx_test_finalize_request;
extern ngx_int_t   ngx_test_finalize_rc;
extern ngx_int_t   ngx_test_handle_write_result;
extern ngx_int_t   ngx_test_handle_read_result;
extern ngx_uint_t  ngx_test_add_timer_calls;
extern ngx_uint_t  ngx_test_del_timer_calls;
extern ngx_int_t   ngx_test_redis_frame_result;
extern ngx_int_t   ngx_test_redis_fill_result;
/* TODO-UNLINK-REPLY-WINDOW: parse_scan overrides. NULL cursor keeps the legacy
 * "0" (last page); a non-NULL one makes the stubbed page non-terminal so the
 * suspension path is reachable. Members must be non-empty for read_sscan to
 * call the page callback at all. */
/* Forward declarations for the extracted redis walk functions: the extractor
 * emits them in source order, so walk_suspend (which names sscan_resume) and
 * read_sscan (which names sscan_advance) are compiled before their definitions.
 * The real translation unit has these at the top of the file for the same
 * reason. */
static void ngx_http_cache_turbo_redis_sscan_resume(void *opaque, ngx_int_t rc);
static void ngx_http_cache_turbo_redis_sscan_advance(
    ngx_http_cache_turbo_redis_op_t *op, ngx_str_t cursor);

/* sscan_resume takes this for an ?all=1 SCAN walk (no tag key). No case here
 * drives one, so reaching it is a test fault. */
static void
ngx_http_cache_turbo_redis_scan_advance(ngx_http_cache_turbo_redis_op_t *op,
    ngx_str_t cursor)
{
    (void) op; (void) cursor;
    abort();
}

/* NIT-E: forced ngx_del_event failure; NGX_OK (the reset default) disables. */
extern ngx_int_t   ngx_test_del_event_result;
/* GRIND-C7: the re-arm oracle. ngx_test_add_event_calls counts genuine
 * ngx_add_event registrations; ngx_test_add_event_result forces a refusal. */
extern ngx_uint_t  ngx_test_add_event_calls;
extern ngx_int_t   ngx_test_add_event_result;
extern const char *ngx_test_redis_parse_cursor;
extern ngx_str_t  *ngx_test_redis_parse_members;
extern ngx_uint_t  ngx_test_redis_parse_nmembers;
extern ngx_int_t   ngx_test_redis_frame_scan_result;
extern size_t      ngx_test_redis_frame_scan_next;
extern ngx_int_t   ngx_test_redis_parse_array_result;
extern ngx_uint_t  ngx_test_redis_parse_array_calls;
extern ngx_uint_t  ngx_test_members_calls;
extern ngx_str_t  *ngx_test_members;
extern ngx_uint_t  ngx_test_nmembers;
extern const ngx_http_cache_turbo_redis_walk_t *ngx_test_walk;
extern ngx_int_t   ngx_test_members_result;

#define ngx_str_set(str, text)                                               \
    do {                                                                     \
        (str)->len = sizeof(text) - 1;                                       \
        (str)->data = (u_char *) text;                                       \
    } while (0)

#define ngx_test_log_error(level, log, err, fmt, ...)                        \
    do {                                                                     \
        ngx_test_log_calls++;                                                \
        ngx_test_log_level = (level);                                        \
        ngx_test_log_errno = (err);                                          \
        ngx_test_log = (log);                                                \
        ngx_test_log_format = (fmt);                                         \
    } while (0)

#define ngx_log_error ngx_test_log_error

typedef struct {
    ngx_uint_t log_level;
} ngx_test_marker_log_t;

/* Marker reader tests use a real threshold instead of an opaque log handle. */
#define ngx_test_marker_log_error(level, log, ...)                            \
    do {                                                                     \
        if (((const ngx_test_marker_log_t *) (log))->log_level >= (level)) {  \
            ngx_test_log_error(level, log, __VA_ARGS__);                      \
        }                                                                    \
    } while (0)

static void ngx_http_cache_turbo_mc_op_fail(
    ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_mc_get_finish(
    ngx_http_cache_turbo_mc_op_t *op, ngx_int_t result,
    u_char *blob, size_t blob_len);
static void ngx_http_cache_turbo_redis_walk_finish(
    ngx_http_cache_turbo_redis_op_t *op, ngx_str_t *members,
    ngx_uint_t nmembers);
static void ngx_http_cache_turbo_redis_get_finish(
    ngx_http_cache_turbo_redis_op_t *op, ngx_int_t result,
    u_char *blob, size_t blob_len);
static void ngx_http_cache_turbo_redis_lock_finish(
    ngx_http_cache_turbo_redis_op_t *op, ngx_int_t result);
static void ngx_http_cache_turbo_redis_op_fail(
    ngx_http_cache_turbo_redis_op_t *op);

static ngx_int_t
ngx_http_cache_turbo_send_json(ngx_http_request_t *r, ngx_uint_t status,
    ngx_str_t *body)
{
    ngx_test_send_json_calls++;
    ngx_test_send_json_request = r;
    ngx_test_send_json_status = status;
    ngx_test_send_json_body = *body;
    return ngx_test_send_json_result;
}

static void
ngx_http_cache_turbo_mc_backoff_arm(ngx_addr_t *addr, ngx_msec_t delay)
{
    ngx_test_mc_arm_calls++;
    ngx_test_mc_arm_addr = addr;
    ngx_test_mc_arm_delay = delay;
}

static void
ngx_http_cache_turbo_mc_backoff_clear(ngx_addr_t *addr)
{
    (void) addr;
    ngx_test_mc_clear_calls++;
}

static void
ngx_http_cache_turbo_redis_backoff_arm(ngx_addr_t *addr, ngx_msec_t delay)
{
    ngx_test_redis_arm_calls++;
    ngx_test_redis_arm_addr = addr;
    ngx_test_redis_arm_delay = delay;
}

static void
ngx_http_cache_turbo_redis_backoff_clear(ngx_addr_t *addr)
{
    (void) addr;
    ngx_test_redis_clear_calls++;
}

static u_char *
ngx_strlchr(u_char *p, u_char *last, u_char c)
{
    while (p < last) {
        if (*p == c) {
            return p;
        }
        p++;
    }
    return NULL;
}

/* CT-STATS-VHOST-BACKEND: the real helpers are sliced from the shipped sources
 * (extract_error_helpers.sh); the stub op_dones call them first exactly as the
 * shipped op_done does, so the exactly-once guard is exercised end to end. */
static void ngx_http_cache_turbo_mc_l2_account(
    ngx_http_cache_turbo_mc_op_t *op);
static void ngx_http_cache_turbo_redis_l2_account(
    ngx_http_cache_turbo_redis_op_t *op);

static void
ngx_http_cache_turbo_mc_op_done(ngx_http_cache_turbo_mc_op_t *op)
{
    ngx_http_cache_turbo_mc_l2_account(op);
    ngx_test_mc_done_calls++;
    ngx_test_mc_done_op = op;
}

/* The state of the op's read event when op_done ran: op_done closes the
 * connection, so the event must be quiet by then. */
static unsigned  ngx_test_redis_done_timer_set;
static unsigned  ngx_test_redis_done_active;

static void
ngx_http_cache_turbo_redis_op_done(ngx_http_cache_turbo_redis_op_t *op)
{
    if (op->peer.connection != NULL && op->peer.connection->read != NULL) {
        ngx_test_redis_done_timer_set = op->peer.connection->read->timer_set;
        ngx_test_redis_done_active = op->peer.connection->read->active;
    }
    ngx_http_cache_turbo_redis_l2_account(op);
    ngx_test_redis_done_calls++;
    ngx_test_redis_done_op = op;
}

/* TODO-REDIS-PAGINATION scaffolding for read_sscan's page rotation. The stubbed
 * parse_scan always returns cursor "0", so the reader always takes its
 * completion path and none of this runs -- it exists so the extracted reader
 * compiles unchanged against the mock. */
#ifndef ngx_pagesize
#define ngx_pagesize  4096
#endif
#ifndef ngx_min
#define ngx_min(a, b)  ((a) < (b) ? (a) : (b))
#endif

typedef ngx_int_t  ngx_msec_int_t;

#define NGX_HTTP_CACHE_TURBO_REDIS_SCAN_MAX_PAGES  (1024 * 1024)
/* CT-SCANDEL-TERMINATE-LEAK: the per-op reply ceiling scan_del installs. Only
 * the allocation arms above the registration read it, and this shim's
 * ngx_pnalloc ignores its size argument, so the exact value is not load-bearing
 * here -- it matches production's so the extracted code compiles unchanged. */
#ifndef NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY
#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY  (64 * 1024 * 1024)
#endif
#ifndef ngx_string
#define ngx_string(str)  { sizeof(str) - 1, (u_char *) str }
#endif
#ifndef NGX_ABORT
#define NGX_ABORT  (-6)
#endif

static ngx_msec_t  ngx_current_msec;
static int         ngx_posted_events;
static struct { void *log; }  ngx_cycle_stub;
#define ngx_cycle  (&ngx_cycle_stub)

#define ngx_post_event(ev, q)  do { (void) (ev); (void) (q); } while (0)

/* GRIND-C7: sscan_advance's page rotation, made REACHABLE.
 *
 * Both of these used to return NULL unconditionally, which made every
 * sscan_advance call bail into walk_finish before it could get as far as
 * re-arming the read event -- so the re-arm was untestable and, as it turned
 * out, wrong. ngx_test_rotation_ok = 1 lets the rotation succeed so the tail
 * of sscan_advance actually runs. It defaults to 0, preserving the previous
 * always-fails behaviour every earlier test was written against. */
static int  ngx_test_rotation_ok;

/* Page rotations tried by sscan_advance. scan_pages counts pages READ, so this
 * is what tells whether a walk went on. */
static int  ngx_test_rotation_calls;

static ngx_buf_t *
ngx_http_cache_turbo_redis_sscan_cmd(ngx_pool_t *pool, ngx_str_t *tagkey,
    ngx_str_t *cursor)
{
    static ngx_buf_t  cmd;

    (void) pool; (void) tagkey; (void) cursor;

    return ngx_test_rotation_ok ? &cmd : NULL;
}

static void *
ngx_create_pool(size_t size, void *log)
{
    static ngx_pool_t  rotated;

    (void) size;
    (void) log;

    ngx_test_rotation_calls++;

    return ngx_test_rotation_ok ? &rotated : NULL;
}

/* CT-SSCAN-TERMINATE-LEAK: the page settle, STUBBED.
 *
 * The real one walks the page's member array and issues the SREM that strips
 * tag membership, needing the whole L2 surface. The arm under test -- the
 * awaited UNLINK's completion arriving on a TERMINATED request -- returns long
 * before reaching it, and the still-live arm is exercised here only as a
 * negative control against an over-broad change. Counting the call is
 * therefore both sufficient and the honest boundary: it says whether the
 * completion took the live path, without pretending to model the SREM. */
struct ngx_http_cache_turbo_tagpurge_s;
static ngx_uint_t  ngx_test_page_settle_calls;
static ngx_int_t   ngx_test_page_settle_result;

static ngx_int_t
ngx_http_cache_turbo_tag_purge_page_settle(void *tp, ngx_int_t rc)
{
    (void) tp; (void) rc;
    ngx_test_page_settle_calls++;
    return ngx_test_page_settle_result;
}

/* CT-SSCAN-TERMINATE-LEAK: pool destruction is COUNTED, not merely accepted.
 * The awaited UNLINK's completion must release the page scratch exactly once
 * whichever arm it takes, and "exactly once" is only assertable if the shim
 * observes each release. `last_destroyed` lets a test tell WHICH pool went. */
static ngx_uint_t   ngx_test_destroy_pool_calls;
static ngx_pool_t  *ngx_test_last_destroyed_pool;

static void
ngx_destroy_pool(ngx_pool_t *pool)
{
    ngx_test_destroy_pool_calls++;
    ngx_test_last_destroyed_pool = pool;
}

/* CT-SCANDEL-TERMINATE-LEAK: the walks' page reply buffer is ngx_min(4 pages,
 * MAX_ITER_REPLY) = 16 KiB, so a 256-byte arena made scan_del bail in its rbuf
 * arm before it could ever reach the cleanup registration -- the registration
 * would have been untestable, and silently so. The arena is sized to hold that
 * buffer; ngx_test_pnalloc_fails is the explicit switch for tests that want the
 * failure arm, replacing the accidental size-based one.
 *
 * It BUMPS rather than handing the same block to every caller: scan_del has two
 * live allocations at once, and a shared block would alias them. Nothing under
 * test reads those buffers back today, so aliasing would not fail now -- it
 * would fail a later test that checks reply or cursor CONTENT, and pass for the
 * wrong reason until then. `used` is reset by reset_observations. */
static int     ngx_test_pnalloc_fails;
static int     ngx_test_pnalloc_fail_at;
static size_t  ngx_test_pnalloc_used;

/* The growth fixtures use individually releasable allocations. Record their
 * owners so a free through the operation pool cannot release a scan buffer. */
static struct {
    ngx_pool_t  *pool;
    void        *data;
    size_t       size;
} ngx_test_growth_allocations[3];
static int     ngx_test_track_growth;
static size_t  ngx_test_growth_allocs;
static size_t  ngx_test_growth_frees;
static size_t  ngx_test_growth_live_bytes;

static void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    /* 32 KiB: memcached_get takes a 16 KiB reply buffer AND its key buffer
     * from one call, so a 16 KiB arena would fail its key allocation by size
     * (CT-STATS-OUTCOMES-L2). */
    static u_char storage[32 * 1024];

    if (ngx_test_track_growth) {
        size_t  i = ngx_test_growth_allocs;
        void   *data;

        if (ngx_test_pnalloc_fails
            || i == sizeof(ngx_test_growth_allocations)
                    / sizeof(ngx_test_growth_allocations[0]))
        {
            return NULL;
        }
        data = malloc(size);
        if (data == NULL) {
            return NULL;
        }
        ngx_test_growth_allocations[i].pool = pool;
        ngx_test_growth_allocations[i].data = data;
        ngx_test_growth_allocations[i].size = size;
        ngx_test_growth_allocs++;
        ngx_test_growth_live_bytes += size;
        return data;
    }

    if (ngx_test_pnalloc_fails
        || (ngx_test_pnalloc_fail_at > 0 && --ngx_test_pnalloc_fail_at == 0)
        || size > sizeof(storage) - ngx_test_pnalloc_used)
    {
        return NULL;
    }

    ngx_test_pnalloc_used += size;

    return storage + ngx_test_pnalloc_used - size;
}

static ngx_int_t
ngx_pfree(ngx_pool_t *pool, void *data)
{
    size_t  i;

    for (i = 0; i < ngx_test_growth_allocs; i++) {
        if (ngx_test_growth_allocations[i].pool == pool
            && ngx_test_growth_allocations[i].data == data)
        {
            ngx_test_growth_live_bytes -= ngx_test_growth_allocations[i].size;
            ngx_test_growth_frees++;
            free(data);
            ngx_test_growth_allocations[i].data = NULL;
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}

/* CT-SCANDEL-TERMINATE-LEAK scaffolding: the three collaborators the extracted
 * scan_del calls, plus a cleanup-list model.
 *
 * ngx_pool_cleanup_add mirrors the real one's gate, checked against nginx's
 * src/core/ngx_palloc.c: it returns NULL ONLY on allocation failure, and for
 * the size == 0 form this caller uses it hands back a record with handler and
 * data both NULL. The test drives that failure through ngx_test_cleanup_add_fails
 * rather than by hand-setting op fields, so the extracted registration's NULL
 * arm is reached the same way production reaches it.
 *
 * What is NOT modelled: the real one pushes the record onto p->cleanup and the
 * pool's destruction later runs the list. This shim's ngx_pool_t is a token
 * stub with no cleanup list and its ngx_destroy_pool is a counter, so records
 * come from a fixed array instead and nothing here runs them. That is the
 * honest boundary: this test pins that scan_del REGISTERS the detach with the
 * right handler and data, which is precisely what was missing; that a
 * registered r->pool cleanup is actually invoked on request teardown is
 * nginx's own contract, and what the handler then does is already pinned by
 * test_redis_walk_detach_on_request_teardown. ngx_test_cleanup_count is the
 * observable separating a registering scan_del from the unpatched one. */
static int                 ngx_test_cleanup_add_fails;
static ngx_uint_t          ngx_test_cleanup_count;
static ngx_pool_cleanup_t  ngx_test_cleanups[4];

/* __attribute__((unused)) is for the NEGATIVE CONTROL, not for production: the
 * SCANDEL_REGISTER mutation is precisely "scan_del does not call this", which
 * leaves the shim's only caller gone and -Werror=unused-function rejecting the
 * mutant before the assertion can run. Suppressing that here is what lets the
 * control observe the missing registration instead of a compile error. */
static ngx_pool_cleanup_t *
ngx_pool_cleanup_add(ngx_pool_t *pool, size_t size) __attribute__((unused));

static ngx_pool_cleanup_t *
ngx_pool_cleanup_add(ngx_pool_t *pool, size_t size)
{
    ngx_pool_cleanup_t  *c;

    (void) pool;
    (void) size;

    if (ngx_test_cleanup_add_fails
        || ngx_test_cleanup_count >= sizeof(ngx_test_cleanups)
                                     / sizeof(ngx_test_cleanups[0]))
    {
        return NULL;
    }

    c = &ngx_test_cleanups[ngx_test_cleanup_count++];
    c->handler = NULL;
    c->data = NULL;

    return c;
}

/* The op the extracted scan_del builds. op_create is stubbed rather than
 * extracted: it only wraps ngx_create_pool + ngx_pcalloc, and the test needs a
 * STABLE op address to assert cln->data against. */
static ngx_http_cache_turbo_vhost_slot_t *ngx_test_set_vhost;
static ngx_http_cache_turbo_redis_op_t  ngx_test_scan_op;
static int                              ngx_test_op_create_fails;

static ngx_http_cache_turbo_redis_op_t *
ngx_http_cache_turbo_redis_op_create(ngx_http_cache_turbo_loc_conf_t *clcf)
{
    static ngx_pool_t  op_pool;

    if (ngx_test_op_create_fails) {
        return NULL;
    }

    memset(&ngx_test_scan_op, 0, sizeof(ngx_test_scan_op));
    ngx_test_scan_op.pool = &op_pool;
    ngx_test_scan_op.rpool = &op_pool;
    ngx_test_scan_op.vhost = ngx_test_set_vhost;
    ngx_test_scan_op.timeout = clcf->redis_timeout;

    return &ngx_test_scan_op;
}

/* SCAN's per-page command encoder. Succeeds under the same ngx_test_rotation_ok
 * switch the SSCAN encoder uses, so a test that lets the walk get as far as the
 * launch does not have to enable two unrelated flags. */
static ngx_buf_t *
ngx_http_cache_turbo_redis_scan_cmd(ngx_pool_t *pool,
    ngx_http_cache_turbo_loc_conf_t *clcf, ngx_str_t *cursor)
{
    static ngx_buf_t  cmd;

    (void) pool; (void) clcf; (void) cursor;

    return ngx_test_rotation_ok ? &cmd : NULL;
}

/* The connect/arm step, stubbed. Whether it SUCCEEDS decides which of
 * scan_del's two post-registration arms runs, which is exactly what the
 * failure-path assertion needs to steer. */
static ngx_uint_t  ngx_test_launch_calls;
static ngx_int_t   ngx_test_launch_result;
/* CT-STATS-OUTCOMES-L2: the reason a failed launch tags the op with (the
 * real launch tags BACKOFF for the armed window, CONNECT/OTHER otherwise);
 * 0 leaves op->reason alone, as every pre-existing test expects. */
static ngx_uint_t  ngx_test_launch_reason;

/* The SCAN reply reader, referenced by scan_del only as the handler it hands
 * to the launch. The launch is stubbed, so this is never called -- but taking
 * its address needs a definition. */
static void
ngx_http_cache_turbo_redis_read_scan(ngx_event_t *rev)
{
    (void) rev;
}

static ngx_int_t
ngx_http_cache_turbo_redis_launch(ngx_http_cache_turbo_redis_op_t *op,
    ngx_http_cache_turbo_loc_conf_t *clcf, void (*read_handler)(ngx_event_t *))
{
    (void) clcf; (void) read_handler;

    ngx_test_launch_calls++;

    if (ngx_test_launch_result != NGX_OK && ngx_test_launch_reason != 0) {
        op->reason = ngx_test_launch_reason & 7u;
    }

    return ngx_test_launch_result;
}

/* CT-STATS-OUTCOMES-L2: the collaborators the extracted GET launchers
 * (redis_get, memcached_get) call around the code under test, which is only
 * which ctx bit each NGX_DECLINED sets. Every allocation and the encode have
 * a fail switch so each decline arm is reached the way production reaches
 * it; the readers, detach and parked handler are referenced only by address.
 * Reset by reset_observations. */
static int         ngx_test_encode_fails;
static int         ngx_test_mc_op_create_fails;
static int         ngx_test_temp_buf_fails;
static size_t      ngx_test_temp_buf_calls;
static ngx_int_t   ngx_test_mc_connect_result;
static ngx_uint_t  ngx_test_mc_connect_reason;
static ngx_uint_t  ngx_test_mc_connect_calls;

#define ngx_cpymem(dst, src, n)  (((u_char *) memcpy(dst, src, n)) + (n))

static size_t
ngx_http_cache_turbo_redis_get_reply_max(size_t max_size)
{
    return max_size + 64;
}

static u_char *
ngx_hex_dump(u_char *dst, const u_char *src, size_t len)
{
    static const char hex[] = "0123456789abcdef";

    while (len--) {
        *dst++ = hex[*src >> 4];
        *dst++ = hex[*src++ & 0x0f];
    }

    return dst;
}

static ngx_buf_t *
ngx_http_cache_turbo_redis_encode(ngx_pool_t *pool, ngx_str_t *argv,
    ngx_uint_t argc)
{
    static ngx_buf_t  cmd;

    (void) pool; (void) argv; (void) argc;

    return ngx_test_encode_fails ? NULL : &cmd;
}

static void
ngx_http_cache_turbo_redis_read_get(ngx_event_t *rev)
{
    (void) rev;
}

static void
ngx_http_cache_turbo_parked_handler(ngx_http_request_t *r)
{
    (void) r;
}

static ngx_http_cache_turbo_mc_op_t  ngx_test_mc_get_op;

static ngx_http_cache_turbo_mc_op_t *
ngx_http_cache_turbo_mc_op_create(ngx_http_cache_turbo_loc_conf_t *clcf)
{
    static ngx_pool_t  op_pool;

    if (ngx_test_mc_op_create_fails) {
        return NULL;
    }

    memset(&ngx_test_mc_get_op, 0, sizeof(ngx_test_mc_get_op));
    ngx_test_mc_get_op.pool = &op_pool;
    ngx_test_mc_get_op.clcf = clcf;
    ngx_test_mc_get_op.vhost = ngx_test_set_vhost;

    return &ngx_test_mc_get_op;
}

static ngx_buf_t *
ngx_create_temp_buf(ngx_pool_t *pool, size_t size)
{
    static ngx_buf_t  b;
    static u_char     storage[512];

    (void) pool;

    ngx_test_temp_buf_calls++;
    if (ngx_test_temp_buf_fails || size > sizeof(storage)) {
        return NULL;
    }

    b.pos = storage;
    b.last = storage;

    return &b;
}

static ngx_int_t
ngx_http_cache_turbo_mc_connect(ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr, void (*read_handler)(ngx_event_t *))
{
    (void) addr; (void) read_handler;

    ngx_test_mc_connect_calls++;

    if (ngx_test_mc_connect_result != NGX_OK
        && ngx_test_mc_connect_reason != 0)
    {
        op->reason = ngx_test_mc_connect_reason & 7u;
    }

    return ngx_test_mc_connect_result;
}

static void
ngx_http_cache_turbo_mc_read_get(ngx_event_t *rev)
{
    (void) rev;
}

static void
ngx_http_cache_turbo_mc_get_detach(void *data)
{
    (void) data;
}

static void
ngx_http_cache_turbo_blob_clear_vetted(u_char *blob, size_t blob_len)
{
    (void) blob;
    (void) blob_len;
}

static void
ngx_test_resume_note(char call)
{
    if (ngx_test_resume_seq_len < sizeof(ngx_test_resume_seq) - 1) {
        ngx_test_resume_seq[ngx_test_resume_seq_len++] = call;
        ngx_test_resume_seq[ngx_test_resume_seq_len] = '\0';
    }
}

/* Stands in for the static inline in ngx_http_cache_turbo_internal.h, which
 * this shim does not include. */
static void
ngx_http_cache_turbo_unpark(ngx_http_request_t *r)
{
    (void) r;
    ngx_test_unpark_calls++;
    ngx_test_resume_note('U');
}

static void
ngx_http_core_run_phases(ngx_http_request_t *r)
{
    (void) r;
    ngx_test_phase_calls++;
    ngx_test_resume_note('R');
}

static void
ngx_http_run_posted_requests(ngx_connection_t *c)
{
    (void) c;
    ngx_test_posted_calls++;
    ngx_test_resume_note('P');
}

static void
ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_test_finalize_calls++;
    ngx_test_resume_note('F');
    ngx_test_finalize_request = r;
    ngx_test_finalize_rc = rc;
}

#define NGX_READ_EVENT   0
#define NGX_WRITE_EVENT  1

/* GRIND-C7: poller REGISTRATION. Counted, because a registration counter is
 * the only observable that a genuine ngx_add_event happened -- `active` alone
 * cannot separate "re-added" from "was never removed". */
static ngx_int_t ngx_add_event(ngx_event_t *ev, ngx_int_t event,
    ngx_uint_t flags) __attribute__((unused));

static ngx_int_t
ngx_add_event(ngx_event_t *ev, ngx_int_t event, ngx_uint_t flags)
{
    (void) event;
    (void) flags;

    if (ngx_test_add_event_result != NGX_OK) {
        return ngx_test_add_event_result;
    }

    ev->active = 1;
    ngx_test_add_event_calls++;
    return NGX_OK;
}

static ngx_int_t
ngx_handle_write_event(ngx_event_t *ev, ngx_uint_t flags)
{
    (void) ev;
    (void) flags;
    return ngx_test_handle_write_result;
}

/*
 * GRIND-C7: ngx_handle_read_event, ported FAITHFULLY from nginx's
 * src/event/ngx_event.c rather than stubbed.
 *
 * The stub it replaces returned a canned status and touched nothing, so any
 * assertion about re-arming was vacuous: registered and unregistered were
 * indistinguishable. The whole point of the defect under test is that the real
 * function is NOT unconditional -- under NGX_USE_CLEAR_EVENT (epoll/kqueue)
 * and NGX_USE_LEVEL_EVENT alike it calls ngx_add_event only when
 * `!ev->active && !ev->ready`, so a stale `ready` left over from a consumed
 * reply silently suppresses the registration. Modelling that gate is what
 * makes ngx_test_add_event_calls a real oracle.
 *
 * ngx_test_handle_read_result still forces a failure return for the callers
 * that need one; it is checked first so those tests keep working.
 */
static ngx_int_t
ngx_handle_read_event(ngx_event_t *ev, ngx_uint_t flags)
{
    (void) flags;

    if (ngx_test_handle_read_result != NGX_OK) {
        return ngx_test_handle_read_result;
    }

    if (!ev->active && !ev->ready) {
        if (ngx_add_event(ev, NGX_READ_EVENT, 0) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

static void
ngx_add_timer(ngx_event_t *ev, ngx_msec_t timeout)
{
    (void) timeout;
    ev->timer_set = 1;
    ngx_test_add_timer_calls++;
}

static void
ngx_del_timer(ngx_event_t *ev)
{
    ev->timer_set = 0;
    ngx_test_del_timer_calls++;
}


/* Mirrors nginx's poller de-registration: the suspension calls this to stop the
 * SSCAN connection waking while the walk is parked. */
static ngx_int_t ngx_del_event(ngx_event_t *ev, ngx_int_t event,
    ngx_uint_t flags) __attribute__((unused));

static ngx_int_t
ngx_del_event(ngx_event_t *ev, ngx_int_t event, ngx_uint_t flags)
{
    (void) event;
    (void) flags;
    /* NIT-E: injectable failure, so the suspension's resume_doomed arm -- the
     * branch taken when the connection CANNOT be disarmed -- has coverage
     * instead of being unreachable in both harnesses. */
    if (ngx_test_del_event_result != NGX_OK) {
        return ngx_test_del_event_result;
    }
    ev->active = 0;
    return NGX_OK;
}

/* read_drain calls it only for an awaited delete, which test_l2_del_cb.c
 * covers with the real function. */
static ngx_int_t
ngx_http_cache_turbo_redis_resp_len_line(u_char *p, u_char *crlf,
    ngx_int_t *len)
{
    (void) p; (void) crlf; (void) len;
    abort();
}

static ngx_int_t
ngx_http_cache_turbo_redis_frame(u_char *p, u_char *end, size_t room,
    ngx_uint_t depth, u_char **next)
{
    (void) p;
    (void) room;
    (void) depth;
    *next = end;
    return ngx_test_redis_frame_result;
}

static ngx_int_t
ngx_test_redis_fill(ngx_http_cache_turbo_redis_op_t *op,
    ngx_event_t *rev)
{
    (void) op;
    (void) rev;
    return ngx_test_redis_fill_result;
}

static ngx_int_t
ngx_http_cache_turbo_redis_frame_scan(ngx_http_cache_turbo_redis_op_t *op,
    u_char **next)
{
    *next = op->rbuf + ngx_test_redis_frame_scan_next;
    return ngx_test_redis_frame_scan_result;
}

/* TODO-REDIS-PAGINATION: the tag walk is SSCAN now, whose reply is parse_scan's
 * [cursor, members] shape -- parse_array went with the SMEMBERS reader. The
 * stub keeps the same observation counters (the assertions are about WHEN the
 * reader parses, not which parser), and yields cursor "0" -- UNLESS a test
 * overrides ngx_test_redis_parse_cursor -- so the stubbed page is the walk's
 * last: read_sscan then takes its completion path rather than rotating a page
 * pool this shim does not provide. The suspension test sets that override
 * precisely because a last page never suspends. */
static ngx_int_t
ngx_http_cache_turbo_redis_parse_scan(
    ngx_http_cache_turbo_redis_op_t *op, ngx_str_t *cursor,
    ngx_str_t **members, ngx_uint_t *nmembers)
{
    static u_char  zero[] = "0";

    (void) op;
    ngx_test_redis_parse_array_calls++;
    /* TODO-UNLINK-REPLY-WINDOW: cursor "0" (a LAST page, so read_sscan
     * completes rather than rotating a pool this shim does not provide) unless
     * a test asks for a non-terminal one. The suspension assertions need a
     * NON-"0" cursor, because a last page never suspends: its callback's
     * verdict is consumed by the completion path instead. */
    if (ngx_test_redis_parse_cursor != NULL) {
        cursor->data = (u_char *) ngx_test_redis_parse_cursor;
        cursor->len = strlen(ngx_test_redis_parse_cursor);
    } else {
        cursor->data = zero;
        cursor->len = 1;
    }
    *members = ngx_test_redis_parse_members;
    *nmembers = ngx_test_redis_parse_nmembers;
    return ngx_test_redis_parse_array_result;
}

static ngx_uint_t
ngx_http_cache_turbo_redis_pool_blocks(ngx_pool_t *pool)
{
    return pool == NULL ? 0 : pool->token;
}

/* BP-B2 park-generation guard: the extracted callbacks see the release
 * (empty) form, matching a build without TEST_FAULTS. */
#define NGX_HTTP_CACHE_TURBO_PARK_GEN_FIELD
#define CT_PARK_ENTER(r, op)
#define CT_PARK_CHECK(r, op, site, drop)
#define CT_PARK_TEST_STALE(r, op)

/* SET ordering test collaborators; real SET and backoff helpers are extracted. */
#define NGX_INT64_LEN 32
#define NGX_TIME_T_LEN 32
#define NGX_SIZE_T_LEN 32
#define NGX_HTTP_CACHE_TURBO_MC_MAX_VALUE (1024 * 1024)
static ngx_uint_t ngx_test_set_armed, ngx_test_set_dispatches;
static ngx_atomic_t ngx_http_cache_turbo_redis_test_backoff_skips;
static ngx_atomic_t ngx_http_cache_turbo_mc_test_backoff_skips;
static ngx_int_t ngx_test_set_dispatch_result;
static ngx_int_t
ngx_http_cache_turbo_redis_backoff_active(ngx_addr_t *addr, ngx_msec_t delay)
{
    (void) addr;
    return delay && ngx_test_set_armed;
}

static ngx_int_t
ngx_http_cache_turbo_mc_backoff_active(ngx_addr_t *addr, ngx_msec_t delay)
{
    (void) addr;
    return delay && ngx_test_set_armed;
}

static time_t
ngx_time(void)
{
    return 100000;
}

static u_char *
ngx_sprintf(u_char *p, const char *fmt, ...)
{
    va_list args;
    char text[64];
    char format[32];
    const char *size_spec;
    size_t format_len;
    int len;

    /* The real backend runtime tests cover command encoding. */
    if (strncmp(fmt, "set ", 4) == 0) {
        *p++ = 'x';
        return p;
    }
    if (strncmp(fmt, "gets ", 5) == 0 || strncmp(fmt, "add ", 4) == 0
        || strncmp(fmt, "cas ", 4) == 0)
    {
        *p++ = (u_char) fmt[0];
        return p;
    }

    va_start(args, fmt);
    if (strcmp(fmt, "%L") == 0) {
        len = snprintf(text, sizeof(text), "%" PRId64, va_arg(args, int64_t));
    } else {
        format_len = strlen(fmt);
        size_spec = strchr(fmt, '%');
        if (format_len >= sizeof(format) || size_spec == NULL
            || strncmp(size_spec, "%uz", 3) != 0
            || strchr(size_spec + 3, '%') != NULL)
        {
            if (fputs("unsupported ngx_sprintf format in error helper shim\n", stderr) == EOF) {
                abort();
            }
            abort();
        }

        memcpy(format, fmt, format_len + 1);
        memcpy(format + (size_spec - fmt), "%zu", 3);
        len = vsnprintf(text, sizeof(text), format, args);
    }
    va_end(args);

    if (len < 0 || (size_t) len >= sizeof(text)) {
        if (fputs("ngx_sprintf output exceeds error helper shim buffer\n", stderr) == EOF) {
            abort();
        }
        abort();
    }

    return ngx_cpymem(p, text, (size_t) len);
}

static ngx_int_t
ngx_http_cache_turbo_redis_launch_impl(ngx_http_cache_turbo_redis_op_t *op,
    ngx_http_cache_turbo_loc_conf_t *clcf, void (*handler)(ngx_event_t *),
    ngx_uint_t checked)
{
    (void) clcf; (void) handler;
    if (op->send && checked) {
        ngx_test_set_dispatches++;
    }
    return ngx_test_set_dispatch_result;
}

static ngx_int_t
ngx_http_cache_turbo_mc_connect_impl(ngx_http_cache_turbo_mc_op_t *op,
    ngx_addr_t *addr, void (*handler)(ngx_event_t *), ngx_uint_t checked)
{
    (void) addr; (void) handler;
    if (op->send && checked) {
        ngx_test_set_dispatches++;
    }
    return ngx_test_set_dispatch_result;
}

#define ngx_palloc ngx_pnalloc
static void ngx_http_cache_turbo_l2_store_done(void *data, ngx_int_t rc)
{
    (void) data;
    (void) rc;
}

#endif
