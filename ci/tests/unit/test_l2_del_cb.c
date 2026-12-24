/*
 * del_cb of both L2 drivers and del_many_cb of the Redis one: what is sent,
 * which replies count as a delete, and that `done` fires exactly once, after the call returned, with its data
 * still valid. The operation is the shipped code from the command encoder to
 * the teardown (extract_l2_del_cb.sh); only the socket is scripted.
 */

#include "ngx_shim_l2_del_cb.h"
#include "generated_l2_del_cb.inc"

#define HEX  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

typedef ngx_int_t (*del_cb_pt)(ngx_http_cache_turbo_loc_conf_t *clcf,
    u_char *key_hash, void (*done)(void *, ngx_int_t), size_t size,
    void **data);

typedef struct {
    const char  *name;
    del_cb_pt    del_cb;
    const char  *command;
} driver_t;

static ngx_int_t
unlink_one(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    void (*done)(void *, ngx_int_t), size_t size, void **data)
{
    ngx_str_t  key = { 4, (u_char *) "ct:a" };

    (void) key_hash;

    return ngx_http_cache_turbo_redis_del_many_cb(clcf, &key, 1, done, size,
                                                  data);
}


/* Same path as UNLINK, but the reply is only checked for an error. */
static ngx_int_t
srem_one(ngx_http_cache_turbo_loc_conf_t *clcf, u_char *key_hash,
    void (*done)(void *, ngx_int_t), size_t size, void **data)
{
    ngx_str_t  key = { 4, (u_char *) "ct:a" };
    ngx_str_t  lead[2] = {
        { 4, (u_char *) "SREM" }, { 8, (u_char *) "ct:tag:t" }
    };

    (void) key_hash;

    return ngx_http_cache_turbo_redis_cmd_many(clcf, lead, 2, &key, 1, 1,
                                               done, size, data);
}


static const driver_t  redis = {
    "redis", ngx_http_cache_turbo_redis_del_cb,
    "*2\r\n$3\r\nDEL\r\n$67\r\nct:" HEX "\r\n"
    "*2\r\n$3\r\nDEL\r\n$72\r\nct:lock:" HEX "\r\n"
};
static const driver_t  redis_unlink = {
    "redis UNLINK", unlink_one,
    "*2\r\n$6\r\nUNLINK\r\n$4\r\nct:a\r\n"
};
static const driver_t  redis_srem = {
    "redis SREM", srem_one,
    "*3\r\n$4\r\nSREM\r\n$8\r\nct:tag:t\r\n$4\r\nct:a\r\n"
};
static const driver_t  memcached = {
    "memcached", ngx_http_cache_turbo_memcached_del_cb,
    "delete ct:" HEX "\r\n"
};

/* What the peer does once `reply` is delivered. */
typedef enum { IDLE, CLOSE, RESET } end_t;

typedef struct {
    const driver_t  *drv;
    const char      *name;
    const char      *reply;
    end_t            end;
    ngx_int_t        rc;
    ngx_uint_t       pooled;
} case_t;

typedef struct {
    char    magic[8];
    size_t  zero;
} token_t;

static ngx_http_cache_turbo_loc_conf_t  conf;
static u_char       hash[32];

static const char  *reply;
static size_t       reply_len, reply_pos, chunk_end;
static end_t        reply_end;
static char         sent[512];
static size_t       sent_len, send_max;
static ngx_int_t    send_result;                 /* 0: accept send_max bytes */

static ngx_uint_t   in_call, fired;
static ngx_int_t    fired_rc;
static void        *fired_data;
static ngx_uint_t   checks;

static char         label[256];


#define CHECK(cond)                                                           \
    do {                                                                      \
        checks++;                                                             \
        if (!(cond)) {                                                        \
            (void) fprintf(stderr, "FAIL [%s] %s:%d: %s\n", label, __FILE__,  \
                    __LINE__, #cond);                                         \
            exit(1);                                                          \
        }                                                                     \
    } while (0)


static void
done(void *data, ngx_int_t rc)
{
    token_t  *t = data;

    CHECK(!in_call);
    if (t != NULL) {
        CHECK(memcmp(t->magic, "del_cb!", 8) == 0);
    }
    fired++;
    fired_rc = rc;
    fired_data = data;
}


static ssize_t
test_send(ngx_connection_t *c, u_char *buf, size_t size)
{
    (void) c;

    if (send_result != 0) {
        return send_result;
    }
    if (size > send_max) {
        size = send_max;
    }
    CHECK(sent_len + size < sizeof(sent));
    memcpy(sent + sent_len, buf, size);
    sent_len += size;
    return (ssize_t) size;
}


static ssize_t
test_recv(ngx_connection_t *c, u_char *buf, size_t size)
{
    (void) c;

    CHECK(size > 0);
    if (reply_pos == reply_len) {
        return reply_end == IDLE ? NGX_AGAIN : reply_end == RESET ? NGX_ERROR : 0;
    }
    if (reply_pos == chunk_end) {
        return NGX_AGAIN;
    }
    if (size > chunk_end - reply_pos) {
        size = chunk_end - reply_pos;
    }
    memcpy(buf, reply + reply_pos, size);
    reply_pos += size;
    return (ssize_t) size;
}


static void
reset(const char *text, end_t end)
{
    memset(&ngx_test_conn, 0, sizeof(ngx_test_conn));
    memset(&ngx_test_read, 0, sizeof(ngx_test_read));
    memset(&ngx_test_write, 0, sizeof(ngx_test_write));
    ngx_test_conn.read = &ngx_test_read;
    ngx_test_conn.write = &ngx_test_write;
    ngx_test_conn.send = test_send;
    ngx_test_conn.recv = test_recv;
    ngx_test_read.data = &ngx_test_conn;
    ngx_test_write.data = &ngx_test_conn;
    ngx_test_conn_open = 0;
    ngx_test_pooled = 0;
    ngx_test_launches = 0;
    ngx_test_launch_fails = 0;
    ngx_test_allocs_left = -1;

    reply = text;
    reply_len = strlen(text);
    reply_pos = 0;
    chunk_end = 0;
    reply_end = end;
    sent_len = 0;
    send_max = sizeof(sent);
    send_result = 0;
    fired = 0;
    fired_rc = 1;
    fired_data = NULL;

    conf.redis_enable = 1;
    conf.redis_prefix.data = (u_char *) "ct:";
    conf.redis_prefix.len = 3;
}


static ngx_int_t
launch(const driver_t *drv, size_t size, void **data)
{
    ngx_int_t  rc;

    *data = &conf;                               /* must be overwritten */
    in_call = 1;
    rc = drv->del_cb(&conf, hash, done, size, data);
    in_call = 0;
    CHECK(fired == 0);
    return rc;
}


/* Launch with a token, as a caller would, and fill it. */
static token_t *
launch_token(const driver_t *drv)
{
    void     *data;
    token_t  *t;

    CHECK(launch(drv, sizeof(token_t), &data) == NGX_DONE);
    CHECK(data != NULL);
    t = data;
    CHECK(t->zero == 0 && t->magic[0] == 0);
    memcpy(t->magic, "del_cb!", 8);
    return t;
}


static void
check_end(void *t, ngx_int_t rc)
{
    CHECK(fired == 1);
    CHECK(fired_rc == rc);
    CHECK(fired_data == t);
    CHECK(ngx_test_live_pools == 0);
    CHECK(!ngx_test_conn_open);
}


/* `first` bytes arrive with the first read, the rest `step` at a time. */
static void
run_case(const case_t *tc, size_t first, size_t step)
{
    size_t    wakes;
    token_t  *t;

    (void) snprintf(label, sizeof(label), "%s: %s, first %zu step %zu",
             tc->drv->name, tc->name, first, step);
    reset(tc->reply, tc->end);
    t = launch_token(tc->drv);
    chunk_end = first < reply_len ? first : reply_len;
    ngx_test_write.handler(&ngx_test_write);

    CHECK(sent_len == strlen(tc->drv->command));
    CHECK(memcmp(sent, tc->drv->command, sent_len) == 0);

    for (wakes = 0; fired == 0 && chunk_end < reply_len; wakes++) {
        CHECK(wakes <= reply_len);
        chunk_end = step < reply_len - chunk_end ? chunk_end + step
                                                 : reply_len;
        ngx_test_read.handler(&ngx_test_read);
    }
    if (fired == 0) {
        CHECK(tc->end == IDLE);                  /* a cut ends it by itself */
        CHECK(ngx_test_read.timer_set);
        ngx_test_read.timedout = 1;
        ngx_test_read.handler(&ngx_test_read);
    }

    check_end(t, tc->rc);
    CHECK(ngx_test_pooled == tc->pooled);
}


static void
test_replies(void)
{
    size_t         i, len, first;
    static char    long_first[400], long_second[400], long_mc[200];

    const case_t  cases[] = {
        { &redis, "both :1", ":1\r\n:1\r\n", IDLE, NGX_OK, 1 },
        { &redis, "both :0", ":0\r\n:0\r\n", IDLE, NGX_OK, 1 },
        { &redis, "object gone, no lock", ":1\r\n:0\r\n", IDLE, NGX_OK, 1 },
        { &redis, "first refused", "-ERR no\r\n:1\r\n", IDLE, NGX_ERROR, 1 },
        { &redis, "second refused", ":1\r\n-ERR no\r\n", IDLE, NGX_ERROR, 1 },
        { &redis, "-READONLY",
          "-READONLY You can't write against a read only replica.\r\n"
          "-READONLY You can't write against a read only replica.\r\n",
          IDLE, NGX_ERROR, 1 },
        { &redis, "-NOPERM",
          "-NOPERM User x has no permissions to run the 'del' command\r\n"
          "-NOPERM User x has no permissions to run the 'del' command\r\n",
          IDLE, NGX_ERROR, 1 },
        { &redis, "-LOADING",
          "-LOADING Redis is loading the dataset in memory\r\n"
          "-LOADING Redis is loading the dataset in memory\r\n",
          IDLE, NGX_ERROR, 1 },
        { &redis, "-MOVED for the lock only",
          ":1\r\n-MOVED 3999 127.0.0.1:6381\r\n", IDLE, NGX_ERROR, 1 },
        { &redis, "first error over recv[]", long_first, IDLE, NGX_ERROR, 0 },
        { &redis, "second error over recv[]", long_second, IDLE,
          NGX_ERROR, 0 },
        { &redis, "cut before a reply", "", CLOSE, NGX_ERROR, 0 },
        { &redis, "cut after one reply", ":1\r\n", CLOSE, NGX_ERROR, 0 },
        { &redis, "reset after one reply", ":1\r\n", RESET, NGX_ERROR, 0 },
        { &redis, "cut inside the second", ":1\r\n:1\r", CLOSE,
          NGX_ERROR, 0 },
        { &redis, "timeout, no reply", "", IDLE, NGX_ERROR, 0 },
        { &redis, "timeout after one reply", ":1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "timeout inside the second", ":1\r\n:", IDLE,
          NGX_ERROR, 0 },
        { &redis, "not RESP", "HTTP/1.1 400 Bad Request\r\n", IDLE,
          NGX_ERROR, 0 },
        { &redis, "large count", ":2147483647\r\n:1\r\n", IDLE, NGX_OK, 1 },
        { &redis, "first :bad", ":bad\r\n:1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "second :bad", ":1\r\n:bad\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "no digits", ":1\r\n:\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "digits then text", ":1\r\n:1x\r\n", IDLE,
          NGX_ERROR, 0 },
        { &redis, "minus sign", ":1\r\n:-1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "plus sign", ":1\r\n:+1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "overflow", ":1\r\n:9223372036854775808\r\n", IDLE,
          NGX_ERROR, 0 },
        { &redis, "both +OK", "+OK\r\n+OK\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "second +OK", ":1\r\n+OK\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "bulk 1", ":1\r\n$1\r\n1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "nil", ":1\r\n$-1\r\n", IDLE, NGX_ERROR, 0 },
        { &redis, "array of :1", ":1\r\n*1\r\n:1\r\n", IDLE,
          NGX_ERROR, 0 },

        { &redis_unlink, ":1", ":1\r\n", IDLE, NGX_OK, 1 },
        { &redis_unlink, ":0", ":0\r\n", IDLE, NGX_OK, 1 },
        { &redis_unlink, "refused", "-NOPERM no\r\n", IDLE, NGX_ERROR, 1 },
        { &redis_unlink, ":bad", ":bad\r\n", IDLE, NGX_ERROR, 0 },
        { &redis_unlink, "+OK", "+OK\r\n", IDLE, NGX_ERROR, 0 },
        { &redis_srem, ":1", ":1\r\n", IDLE, NGX_OK, 1 },
        { &redis_srem, "+OK", "+OK\r\n", IDLE, NGX_OK, 1 },

        { &memcached, "DELETED", "DELETED\r\n", IDLE, NGX_OK, 1 },
        { &memcached, "NOT_FOUND", "NOT_FOUND\r\n", IDLE, NGX_OK, 1 },
        { &memcached, "SERVER_ERROR", "SERVER_ERROR out of memory\r\n", IDLE,
          NGX_ERROR, 0 },
        { &memcached, "CLIENT_ERROR", "CLIENT_ERROR bad command line\r\n",
          IDLE, NGX_ERROR, 0 },
        { &memcached, "ERROR", "ERROR\r\n", IDLE, NGX_ERROR, 0 },
        { &memcached, "reply to a SET", "STORED\r\n", IDLE, NGX_ERROR, 0 },
        { &memcached, "longer word", "DELETEDX\r\n", IDLE, NGX_ERROR, 0 },
        { &memcached, "line over recv[]", long_mc, IDLE, NGX_ERROR, 0 },
        { &memcached, "cut before a reply", "", CLOSE, NGX_ERROR, 0 },
        { &memcached, "cut inside the reply", "DELETED\r", CLOSE,
          NGX_ERROR, 0 },
        { &memcached, "reset inside the reply", "DELE", RESET, NGX_ERROR, 0 },
        { &memcached, "timeout, no reply", "", IDLE, NGX_ERROR, 0 },
        { &memcached, "timeout inside the reply", "DELETED", IDLE,
          NGX_ERROR, 0 },
    };

    (void) snprintf(long_first, sizeof(long_first), "-MISCONF %0300d\r\n:1\r\n", 0);
    (void) snprintf(long_second, sizeof(long_second), ":1\r\n-MISCONF %0300d\r\n",
             0);
    (void) snprintf(long_mc, sizeof(long_mc), "SERVER_ERROR %0150d\r\n", 0);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        len = strlen(cases[i].reply);

        /* Whole, cut in two at every byte, and one byte per read. */
        for (first = 0; first <= len; first++) {
            run_case(&cases[i], first, len + 1);
        }
        run_case(&cases[i], 1, 1);
    }

    /* Bytes behind the last reply answer nothing that was sent. Only whole:
     * split, the reply ends the operation before they arrive. */
    {
        const case_t  extra[] = {
            { &redis, "a third reply", ":1\r\n:1\r\n:1\r\n", IDLE,
              NGX_ERROR, 0 },
            { &memcached, "a second reply", "DELETED\r\nDELETED\r\n", IDLE,
              NGX_ERROR, 0 },
        };

        run_case(&extra[0], strlen(extra[0].reply), 1);
        run_case(&extra[1], strlen(extra[1].reply), 1);
    }
}


/* Nobody waits for the answer: any framed reply lets the connection pool. */
static void
test_no_callback(void)
{
    void  *data = NULL;

    (void) snprintf(label, sizeof(label), "redis UNLINK: no callback");
    reset("+OK\r\n", IDLE);
    CHECK(unlink_one(&conf, hash, NULL, 0, &data) == NGX_DONE);
    chunk_end = reply_len;
    ngx_test_write.handler(&ngx_test_write);
    CHECK(fired == 0 && ngx_test_pooled == 1 && ngx_test_live_pools == 0);
}


static void
test_send_side(const driver_t *drv)
{
    void       *data;
    token_t    *t;
    ngx_uint_t  i;

    /* The socket takes a few bytes at a time. */
    (void) snprintf(label, sizeof(label), "%s: short sends", drv->name);
    reset(drv == &redis ? ":1\r\n:1\r\n" : "DELETED\r\n", IDLE);
    t = launch_token(drv);
    send_max = 7;
    chunk_end = reply_len;
    ngx_test_write.handler(&ngx_test_write);
    CHECK(sent_len == strlen(drv->command));
    CHECK(memcmp(sent, drv->command, sent_len) == 0);
    check_end(t, NGX_OK);

    /* A connect that fails late shows as a failed send. */
    (void) snprintf(label, sizeof(label), "%s: failed send", drv->name);
    reset("", IDLE);
    t = launch_token(drv);
    send_result = NGX_ERROR;
    ngx_test_write.handler(&ngx_test_write);
    check_end(t, NGX_ERROR);

    (void) snprintf(label, sizeof(label), "%s: send timeout", drv->name);
    reset("", IDLE);
    t = launch_token(drv);
    send_result = NGX_AGAIN;
    ngx_test_write.handler(&ngx_test_write);
    CHECK(fired == 0);
    ngx_test_write.timedout = 1;
    ngx_test_write.handler(&ngx_test_write);
    check_end(t, NGX_ERROR);

    /* No data asked for: done gets NULL. */
    (void) snprintf(label, sizeof(label), "%s: no data", drv->name);
    reset(drv == &redis ? ":1\r\n:1\r\n" : "DELETED\r\n", IDLE);
    CHECK(launch(drv, 0, &data) == NGX_DONE);
    CHECK(data == NULL);
    chunk_end = reply_len;
    ngx_test_write.handler(&ngx_test_write);
    check_end(NULL, NGX_OK);

    /* Not sent: done never fires and nothing is left behind. */
    (void) snprintf(label, sizeof(label), "%s: L2 off", drv->name);
    reset("", IDLE);
    conf.redis_enable = 0;
    CHECK(launch(drv, sizeof(token_t), &data) == NGX_OK);
    CHECK(data == NULL && ngx_test_launches == 0);
    CHECK(ngx_test_live_pools == 0);

    (void) snprintf(label, sizeof(label), "%s: failed launch", drv->name);
    reset("", IDLE);
    ngx_test_launch_fails = 1;
    CHECK(launch(drv, sizeof(token_t), &data) == NGX_ERROR);
    CHECK(data == NULL && ngx_test_launches == 1);
    CHECK(ngx_test_live_pools == 0);

    for (i = 0; ; i++) {
        (void) snprintf(label, sizeof(label), "%s: allocation %u fails", drv->name,
                 (unsigned) i);
        reset("", IDLE);
        ngx_test_launch_fails = 1;
        ngx_test_allocs_left = (ngx_int_t) i;
        CHECK(launch(drv, sizeof(token_t), &data) == NGX_ERROR);
        CHECK(data == NULL);
        CHECK(ngx_test_live_pools == 0);
        if (ngx_test_launches != 0) {
            break;                               /* every allocation passed */
        }
    }
    CHECK(i >= 5);
}


int
main(void)
{
    size_t  i;

    for (i = 0; i < sizeof(hash); i++) {
        hash[i] = (u_char) i;
    }

    test_replies();
    test_no_callback();
    test_send_side(&redis);
    test_send_side(&memcached);

    printf("l2 del_cb: %u checks passed\n", (unsigned) checks);
    return 0;
}
