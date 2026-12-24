/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Real registry types and complete init bodies are generated from production.
 * These seams exercise ownership, failure and publication, not nginx slab
 * fragmentation, process synchronization or actual core lifecycle ordering. */
typedef unsigned char u_char;
typedef uintptr_t ngx_uint_t;
typedef intptr_t ngx_int_t;
typedef ngx_int_t ngx_flag_t;
typedef uintptr_t ngx_atomic_uint_t;
typedef intptr_t ngx_atomic_int_t;
typedef volatile ngx_atomic_uint_t ngx_atomic_t;
typedef uintptr_t ngx_msec_t;
typedef int ngx_pid_t;
typedef struct { int unused; } ngx_log_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct { void *elts; ngx_uint_t nelts; } ngx_array_t;
typedef struct { unsigned depth, locks, unlocks; } ngx_shmtx_t;
typedef struct {
    void *data;
    ngx_shmtx_t mutex;
    int log_nomem;
    ngx_uint_t pfree;
    size_t page_charge_size;
} ngx_slab_pool_t;
typedef struct { int unused; } ngx_rbtree_t;
typedef struct { int unused; } ngx_rbtree_node_t;
typedef struct ngx_queue_s ngx_queue_t;
struct ngx_queue_s { ngx_queue_t *prev, *next; };
typedef struct { u_char *addr; size_t size; int exists; void *log; } ngx_shm_t;
typedef struct ngx_shm_zone_s ngx_shm_zone_t;
struct ngx_shm_zone_s {
    void *data;
    ngx_shm_t shm;
    void *tag;
    ngx_int_t (*init)(ngx_shm_zone_t *, void *);
};
typedef struct ngx_list_part_s ngx_list_part_t;
struct ngx_list_part_s { void *elts; ngx_uint_t nelts; ngx_list_part_t *next; };
typedef struct { ngx_list_part_t part; } ngx_list_t;
typedef struct { ngx_list_t shared_memory; } ngx_cycle_t;
static int ngx_http_cache_turbo_module;
#define ngx_inline inline
#define NGX_OK 0
#define NGX_ERROR -1
#define NGX_LOG_EMERG 1
#define NGX_LOG_ERR 4
#define NGX_MAX_SIZE_T_VALUE SIZE_MAX
#define NGX_HTTP_CACHE_TURBO_TEST_FAULTS 1
#define ngx_memcmp memcmp
#define ngx_memcpy(a,b,n) ((void) memcpy(a,b,n))
#define ngx_memzero(a,n) ((void) memset(a,0,n))
#define ngx_atomic_fetch_add(p,n) __atomic_fetch_add(p,n,__ATOMIC_SEQ_CST)
#define ngx_queue_init(q) ((q)->prev=(q), (q)->next=(q))
#define ngx_rbtree_init(t,s,f) ((void)(t), (void)(s), (void)(f))
#define ngx_time() ((time_t) 1000)

static unsigned checks, failures;
#define CHECK(name,condition) do { checks++; if (!(condition)) { \
    (void) fprintf(stderr,"FAIL %s at %s:%d\n",name,__FILE__,__LINE__); exit(1); \
} } while (0)
static unsigned diagnostics, held_locks;
#define ngx_log_error(level, log, ...) do { \
    (void) (level); (void) (log); diagnostics++; \
    CHECK("no-logging-under-slab-lock",held_locks==0); \
} while (0)
static void ngx_http_cache_turbo_rbtree_insert_value(void) {}
static void ngx_shmtx_lock(ngx_shmtx_t *m) {
    CHECK("lock-nonrecursive",m->depth==0); m->depth=1; m->locks++; held_locks++;
}
static void ngx_shmtx_unlock(ngx_shmtx_t *m) {
    CHECK("unlock-owned",m->depth==1); m->depth=0; m->unlocks++; held_locks--;
}

typedef struct { void *ptr; ngx_slab_pool_t *pool; unsigned pages; } allocation_t;
static allocation_t allocations[4096];
static unsigned live, attempts, fail_at;
static void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size) {
    void *p; unsigned i, pages=size==pool->page_charge_size;
    CHECK("slab-lock-held",pool->mutex.depth==1);
    CHECK("allocation-positive",size>0);
    if (++attempts==fail_at) { failures++; return NULL; }
    if (pages && pool->pfree==0) return NULL;
    p=aligned_alloc(64,(size+63)/64*64);
    CHECK("malloc",p!=NULL); memset(p,0xa5,size);
    for(i=0;i<4096;i++) if(allocations[i].ptr==NULL) {
        pool->pfree-=pages;
        allocations[i]=(allocation_t){p,pool,pages}; live++; return p;
    }
    CHECK("allocation-ledger-space",0); return NULL;
}
static void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p) {
    unsigned i;
    CHECK("slab-free-lock-held",pool->mutex.depth==1);
    for(i=0;i<4096;i++) if(allocations[i].ptr==p) {
        CHECK("free-own-zone",allocations[i].pool==pool);
        pool->pfree+=allocations[i].pages;
        free(p); allocations[i].ptr=NULL; live--; return;
    }
    CHECK("no-double-or-foreign-free",0);
}
static void *ngx_slab_alloc(ngx_slab_pool_t *pool,size_t size) {
    void *p; ngx_shmtx_lock(&pool->mutex);
    p=ngx_slab_alloc_locked(pool,size); ngx_shmtx_unlock(&pool->mutex); return p;
}
static void *ngx_slab_calloc(ngx_slab_pool_t *pool,size_t size) {
    void *p=ngx_slab_alloc(pool,size); if(p) memset(p,0,size); return p;
}
static void ngx_slab_free(ngx_slab_pool_t *pool,void *p) {
    ngx_shmtx_lock(&pool->mutex); ngx_slab_free_locked(pool,p);
    ngx_shmtx_unlock(&pool->mutex);
}
static unsigned fail_writer_init, writer_attempts, live_writers;
static int registry_writer_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    int err;
    if (++writer_attempts==fail_writer_init) return ENOMEM;
    err=pthread_mutex_init(mutex,attr);
    if(err==0) live_writers++;
    return err;
}
static int registry_writer_destroy(pthread_mutex_t *mutex) {
    int err=pthread_mutex_destroy(mutex);
    CHECK("destroy-live-unlocked-writer",err==0 && live_writers>0);
    live_writers--;
    return err;
}
#define pthread_mutex_init registry_writer_init
#define pthread_mutex_destroy registry_writer_destroy
#include "registry_types.h"
#include "registry_impl.h"
#undef pthread_mutex_init
#undef pthread_mutex_destroy

typedef struct {
    ngx_http_cache_turbo_zone_t ctx;
    ngx_shm_zone_t zone;
    ngx_array_t pending;
} config_t;

static void config_init(config_t *c,ngx_slab_pool_t *pool,unsigned capacity,unsigned n) {
    unsigned i; ngx_http_cache_turbo_vhost_binding_t **p;
    memset(c,0,sizeof(*c)); c->ctx.vhost_capacity=capacity;
    c->zone.data=&c->ctx; c->zone.shm.addr=(u_char *)pool; c->zone.shm.size=1024*1024;
    if(n==0) return;
    c->pending.elts=calloc(n,sizeof(*p)); CHECK("pending-allocated",c->pending.elts);
    c->pending.nelts=n; c->ctx.vhost_pending=&c->pending; p=c->pending.elts;
    for(i=0;i<n;i++) {
        p[i]=calloc(1,sizeof(**p)); CHECK("binding-allocated",p[i]);
        p[i]->identity.data=malloc(256); CHECK("label-allocated",p[i]->identity.data);
        int len=snprintf((char *)p[i]->identity.data,256,"vhost-%u",i);
        CHECK("label-format",len>0 && len<256); p[i]->identity.len=(size_t)len;
    }
}
static ngx_http_cache_turbo_vhost_binding_t *binding(config_t *c,unsigned i) {
    return ((ngx_http_cache_turbo_vhost_binding_t **)c->pending.elts)[i];
}
static void label(config_t *c,unsigned i,const void *bytes,size_t len) {
    ngx_http_cache_turbo_vhost_binding_t *b=binding(c,i);
    CHECK("fixture-label-bound",len<=256); memcpy(b->identity.data,bytes,len); b->identity.len=len;
}
static void config_free(config_t *c) {
    unsigned i;
    for(i=0;i<c->pending.nelts;i++) {
        ngx_http_cache_turbo_vhost_binding_t *b=binding(c,i);
        if(b) { memset(b->identity.data,0xdd,256); free(b->identity.data); free(b); }
    }
    free(c->pending.elts); memset(c,0,sizeof(*c));
}
static ngx_http_cache_turbo_shctx_t *shared(config_t *c) {
    return ngx_http_cache_turbo_zone_stripe(&c->ctx)->sh;
}
/* A reused mapping registers at the cycle commit (init_module), not in
 * init_zone: model a reload that reaches the commit. */
static ngx_int_t reload_commit(config_t *c,ngx_http_cache_turbo_zone_t *octx) {
    ngx_cycle_t cycle={0};
    ngx_int_t rc=ngx_http_cache_turbo_shm_init_zone(&c->zone,octx);
    if(rc!=NGX_OK) return rc;
    c->zone.tag=&ngx_http_cache_turbo_module;
    c->zone.init=ngx_http_cache_turbo_shm_init_zone;
    cycle.shared_memory.part.elts=&c->zone;
    cycle.shared_memory.part.nelts=1;
    return ngx_http_cache_turbo_shm_init_module(&cycle);
}
static void pool_free(ngx_slab_pool_t *pool) {
    unsigned i;
    ngx_http_cache_turbo_shctx_t *sh=pool->data;
    if(sh) for(i=0;i<sh->vhost_count;i++)
        ngx_http_cache_turbo_reach_writers_destroy(sh->vhost_slots[i],NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    for(i=0;i<4096;i++) if(allocations[i].ptr && allocations[i].pool==pool)
        ngx_slab_free(pool,allocations[i].ptr);
    CHECK("mutex-balanced",pool->mutex.depth==0 && pool->mutex.locks==pool->mutex.unlocks);
    memset(pool,0,sizeof(*pool));
}
static void counters_zero(ngx_http_cache_turbo_vhost_slot_t *s) {
    const u_char zeros[sizeof(s->redis)]={0};
    CHECK("fresh-request-counters",s->hits==0 && s->misses==0);
    CHECK("fresh-origin-counters",s->origin_transport==0 && s->origin_http_5xx==0);
    CHECK("fresh-backend-counters",memcmp(&s->redis,zeros,sizeof(s->redis))==0
                                      && memcmp(&s->memcached,zeros,sizeof(s->memcached))==0);
}
static void capacities(void) {
    const unsigned caps[]={0,1,64,1024}; unsigned t,i;
    for(t=0;t<4;t++) {
        ngx_slab_pool_t pool={0}; config_t c;
        unsigned n=caps[t] ? caps[t]+3 : 0;
        config_init(&c,&pool,caps[t],n);
        CHECK("capacity-init",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==NGX_OK);
        CHECK("capacity-exact-count",shared(&c)->vhost_count==caps[t]);
        CHECK("overflow-distinct-count",shared(&c)->vhost_registry_drops==(caps[t]?3:0));
        CHECK("capacity-retained",shared(&c)->vhost_capacity==caps[t]);
        CHECK("no-payload-charge",shared(&c)->used_bytes==0 && shared(&c)->alloc_failures==0);
        for(i=0;i<caps[t];i++) { CHECK("admitted-binding",binding(&c,i)->slot==shared(&c)->vhost_slots[i]); counters_zero(binding(&c,i)->slot); }
        for(i=caps[t];i<n;i++) CHECK("overflow-null",binding(&c,i)->slot==NULL);
        if(!caps[t]) CHECK("disabled-no-storage",shared(&c)->vhost_slots==NULL);
        config_free(&c); pool_free(&pool);
    }
}
static void labels_and_reload(void) {
    ngx_slab_pool_t pool={0}; config_t old,next,exists;
    ngx_http_cache_turbo_vhost_slot_t *a,*b,*empty;
    const u_char first[]={97,0,98},second[]={97,0,99}; u_char long_label[255];
    memset(long_label,0x58,sizeof(long_label));
    config_init(&old,&pool,4,5);
    label(&old,0,first,sizeof(first)); label(&old,1,second,sizeof(second));
    label(&old,2,first,sizeof(first)); label(&old,3,"",0); label(&old,4,long_label,255);
    CHECK("label-init",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
    a=binding(&old,0)->slot; b=binding(&old,1)->slot; empty=binding(&old,3)->slot;
    CHECK("exact-byte-dedup",binding(&old,2)->slot==a && a!=b && empty!=a);
    CHECK("255-full-bytes",binding(&old,4)->slot->identity.len==255
          && memcmp(binding(&old,4)->slot->identity.data,long_label,255)==0);
    CHECK("shared-owned-label",a->identity.data!=binding(&old,0)->identity.data);
    a->hits=91; b->redis.timeout=37; shared(&old)->used_bytes=123; shared(&old)->hits=19;
    config_init(&next,&pool,4,3); label(&next,0,second,sizeof(second));
    label(&next,1,first,sizeof(first));
    CHECK("lock-fresh-reach-writer",pthread_mutex_lock(&a->reach[0].writer)==0);
    CHECK("lock-fresh-reach-drain",pthread_mutex_lock(&a->reach[0].drain)==0);
    a->reach[0].tail=2;
    CHECK("reload-octx",ngx_http_cache_turbo_shm_init_zone(&next.zone,&old.ctx)==NGX_OK);
    CHECK("reload-retains-locked-reach-writer",shared(&next)==shared(&old)
          && pthread_mutex_trylock(&a->reach[0].writer)==EBUSY
          && pthread_mutex_trylock(&a->reach[0].drain)==EBUSY
          && a->reach[0].tail==2);
    CHECK("reload-unbound-before-commit",binding(&next,0)->slot==NULL && binding(&next,1)->slot==NULL
          && shared(&next)->vhost_registry_drops==0 && next.ctx.vhost_commit_pending==1);
    CHECK("reload-commit",ngx_http_cache_turbo_vhost_commit(&next.zone)==NGX_OK && next.ctx.vhost_commit_pending==0);
    CHECK("commit-idempotent",ngx_http_cache_turbo_vhost_commit(&next.zone)==NGX_OK
          && shared(&next)->vhost_registry_drops==1);
    CHECK("full-existing-match",binding(&next,0)->slot==b && binding(&next,1)->slot==a);
    CHECK("reload-distinct-refusal",shared(&next)->vhost_registry_drops==1);
    CHECK("removed-slot-retained",shared(&next)->vhost_count==4 && shared(&next)->vhost_slots[2]==empty);
    CHECK("repeat-refusal-attempt",reload_commit(&next,&old.ctx)==NGX_OK
          && shared(&next)->vhost_registry_drops==2);
    CHECK("reload-counters-retained",a->hits==91 && b->redis.timeout==37
          && shared(&next)->used_bytes==123 && shared(&next)->hits==19);
    config_free(&old);
    CHECK("immutable-label-lifetime",memcmp(a->identity.data,first,sizeof(first))==0);
    config_init(&exists,&pool,4,1); label(&exists,0,first,sizeof(first)); exists.zone.shm.exists=1;
    CHECK("reload-shm-exists",reload_commit(&exists,NULL)==NGX_OK);
    CHECK("existing-mapping-retains-locked-reach-writer",shared(&exists)==shared(&next)
          && pthread_mutex_trylock(&a->reach[0].writer)==EBUSY);
    CHECK("unlock-reused-reach-writer",pthread_mutex_unlock(&a->reach[0].writer)==0);
    CHECK("unlock-reused-reach-drain",pthread_mutex_unlock(&a->reach[0].drain)==0);
    CHECK("shm-exists-binding",binding(&exists,0)->slot==a && a->hits==91);
    CHECK("absent-identities-retained",shared(&exists)->vhost_count==4);
    config_free(&next); config_free(&exists); pool_free(&pool);
}
static void reach_writer_init_failure(void) {
    ngx_slab_pool_t pool={0}; config_t c,next;
    unsigned before=live, writers=live_writers, logs=diagnostics;
    config_init(&c,&pool,4,2);
    fail_writer_init=writer_attempts+2*NGX_HTTP_CACHE_TURBO_REACH_BACKENDS+4;
    CHECK("reject-failed-reach-writer",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==NGX_ERROR);
    fail_writer_init=0;
    CHECK("failed-reach-writer-not-published",!shared(&c) && !pool.data
          && binding(&c,0)->slot==NULL && live==before && live_writers==writers
          && diagnostics==logs+1);
    config_free(&c); pool_free(&pool);

    config_init(&c,&pool,4,2);
    c.ctx.vhost_capacity_implicit=1;
    fail_writer_init=writer_attempts+2;
    CHECK("implicit-failed-writer-is-drop",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==NGX_OK
          && binding(&c,0)->slot==NULL && binding(&c,1)->slot!=NULL
          && shared(&c)->vhost_registry_drops==1
          && live_writers==writers+2*NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);

    config_init(&next,&pool,4,3);
    fail_writer_init=writer_attempts+2;
    CHECK("reload-failed-writer-is-drop",reload_commit(&next,&c.ctx)==NGX_OK
          && binding(&next,0)->slot==NULL && binding(&next,1)->slot==binding(&c,1)->slot
          && binding(&next,2)->slot!=NULL && shared(&next)->vhost_registry_drops==2
          && live_writers==writers+4*NGX_HTTP_CACHE_TURBO_REACH_BACKENDS);
    fail_writer_init=0;
    CHECK("reload-retries-dropped-writer",reload_commit(&next,&c.ctx)==NGX_OK
          && binding(&next,0)->slot!=NULL && shared(&next)->vhost_registry_drops==2);
    config_free(&c); config_free(&next); pool_free(&pool);
}
static void implicit_cache_headroom(void) {
    ngx_slab_pool_t pool={0}; config_t fresh, rejected, reused, explicit;
    ngx_http_cache_turbo_vhost_slot_t *first;
    size_t slot_size=sizeof(*first)+sizeof("vhost-0")-1;

    pool.pfree=2; pool.page_charge_size=4*sizeof(void *);
    config_init(&fresh,&pool,4,2); fresh.ctx.vhost_capacity_implicit=1;
    CHECK("implicit-table-preserves-cache-headroom",ngx_http_cache_turbo_shm_init_zone(&fresh.zone,NULL)==NGX_OK
          && !shared(&fresh)->vhost_slots && shared(&fresh)->vhost_registry_drops==2
          && !binding(&fresh,0)->slot && !binding(&fresh,1)->slot && pool.pfree==2);
    config_free(&fresh); pool_free(&pool);

    pool.pfree=3; pool.page_charge_size=slot_size;
    config_init(&fresh,&pool,4,2); fresh.ctx.vhost_capacity_implicit=1;
    CHECK("implicit-slot-preserves-cache-headroom",ngx_http_cache_turbo_shm_init_zone(&fresh.zone,NULL)==NGX_OK
          && binding(&fresh,0)->slot && !binding(&fresh,1)->slot
          && shared(&fresh)->vhost_count==1 && shared(&fresh)->vhost_registry_drops==1
          && pool.pfree==2);
    first=binding(&fresh,0)->slot; first->hits=17;

    /* A cache allocation took one protected page before the next reload. */
    pool.pfree=1;
    config_init(&rejected,&pool,4,3); rejected.ctx.vhost_capacity_implicit=1;
    CHECK("implicit-reload-preserves-cache-headroom",reload_commit(&rejected,&fresh.ctx)==NGX_OK
          && binding(&rejected,0)->slot==first && first->hits==17
          && !binding(&rejected,1)->slot && !binding(&rejected,2)->slot
          && shared(&rejected)->vhost_count==1 && shared(&rejected)->vhost_registry_drops==3
          && pool.pfree==1);

    pool.page_charge_size=0;
    config_init(&reused,&pool,4,2); reused.ctx.vhost_capacity_implicit=1;
    CHECK("implicit-reload-fits-existing-slab-chunk",reload_commit(&reused,&rejected.ctx)==NGX_OK
          && binding(&reused,1)->slot && shared(&reused)->vhost_count==2
          && shared(&reused)->vhost_registry_drops==3 && pool.pfree==1);

    pool.page_charge_size=slot_size;
    config_init(&explicit,&pool,4,3);
    CHECK("explicit-reload-can-use-last-page",reload_commit(&explicit,&reused.ctx)==NGX_OK
          && binding(&explicit,2)->slot && shared(&explicit)->vhost_count==3
          && shared(&explicit)->vhost_registry_drops==3 && pool.pfree==0);
    config_free(&fresh); config_free(&rejected); config_free(&reused); config_free(&explicit);
    pool_free(&pool);
}
static void sketch_cache_headroom(void) {
    const unsigned reserve = NGX_HTTP_CACHE_TURBO_VHOST_CACHE_PAGES;
    const u_char zeros[NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH
                       * NGX_HTTP_CACHE_TURBO_SKETCH_ROWS / 2] = {0};
    unsigned i;

    for (i = 0; i < 4; i++) {
        ngx_slab_pool_t pool = {0};
        ngx_http_cache_turbo_shctx_t *sh;
        config_t c;
        pool.pfree = reserve + (i == 1);
        /* A new sketch chunk group costs a page. An existing one does not. */
        if (i != 2) {
            pool.page_charge_size = NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH
                                    * NGX_HTTP_CACHE_TURBO_SKETCH_ROWS / 2;
        }
        config_init(&c, &pool, 4, 1);
        c.ctx.vhost_capacity_implicit = i != 3;
        CHECK("sketch-zone-init", ngx_http_cache_turbo_shm_init_zone(&c.zone, NULL) == NGX_OK);
        CHECK("sketch-keeps-registry", binding(&c, 0)->slot != NULL);
        sh = shared(&c);
        if (i == 0) {
            CHECK("sketch-cannot-spend-implicit-reserve",
                  !sh->sketch && !sh->sketch_width && !sh->sketch_reset_at && pool.pfree == reserve);
        } else {
            CHECK("sketch-admission-and-headroom",
                  sh->sketch && sh->sketch_width == NGX_HTTP_CACHE_TURBO_SKETCH_MIN_WIDTH
                  && pool.pfree == reserve - (i == 3));
            CHECK("admitted-sketch-is-zeroed", memcmp(sh->sketch, zeros, sizeof(zeros)) == 0);
        }
        config_free(&c); pool_free(&pool);
    }
}
static void capacity_changes(void) {
    const unsigned pairs[][2]={{0,1},{1,0},{1,2},{64,1}}; unsigned t,path;
    for(t=0;t<4;t++) for(path=0;path<2;path++) {
        ngx_slab_pool_t pool={0}; config_t old,next; unsigned logs=diagnostics;
        config_init(&old,&pool,pairs[t][0],0);
        CHECK("capacity-change-setup",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
        config_init(&next,&pool,pairs[t][1],0); next.zone.shm.exists=path;
        CHECK("capacity-change-rejected",ngx_http_cache_turbo_shm_init_zone(&next.zone,path?NULL:&old.ctx)==NGX_ERROR);
        CHECK("restart-diagnostic",diagnostics==logs+1);
        CHECK("capacity-change-no-reset",shared(&old)->vhost_capacity==pairs[t][0]);
        config_free(&old); config_free(&next); pool_free(&pool);
    }
}
static void allocation_failures(void) {
    unsigned site,path;
    /* Explicit capacity (vhost_capacity_implicit == 0) keeps the strict
     * fresh-mapping contract: any registry allocation failure fails startup. */
    for(site=1;site<=6;site++) {
        ngx_slab_pool_t pool={0}; config_t c; unsigned before=live;
        config_init(&c,&pool,3,3); attempts=0; fail_at=site;
        CHECK("fresh-failure-result",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==(site==6?NGX_OK:NGX_ERROR));
        if(site<6) CHECK("fresh-failure-no-leak",live==before && pool.data==NULL);
        else CHECK("optional-sketch-failure",shared(&c)->sketch==NULL && shared(&c)->vhost_count==3);
        fail_at=0; config_free(&c); pool_free(&pool);
    }
    for(path=0;path<2;path++) for(site=1;site<=2;site++) {
        ngx_slab_pool_t pool={0}; config_t old,next; unsigned before;
        ngx_http_cache_turbo_vhost_slot_t *slot;
        config_init(&old,&pool,3,1); CHECK("stage-old-init",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
        slot=binding(&old,0)->slot; slot->hits=71; before=live;
        config_init(&next,&pool,3,4); next.zone.shm.exists=path; attempts=0; fail_at=site;
        /* A full slab in a reused mapping drops the identity; the reload proceeds. */
        CHECK("reload-slab-failure-succeeds",reload_commit(&next,path?NULL:&old.ctx)==NGX_OK);
        CHECK("reload-slab-failure-drop",shared(&old)->vhost_count==3 && shared(&old)->vhost_registry_drops==1);
        CHECK("reload-old-slot-valid",shared(&old)->vhost_slots[0]==slot && slot->hits==71
              && binding(&next,0)->slot==slot);
        CHECK("reload-failed-identity-unbound",binding(&next,site)->slot==NULL);
        CHECK("reload-other-identities-bound",binding(&next,3-site)->slot!=NULL && binding(&next,3)->slot!=NULL);
        CHECK("reload-only-published-slots-live",live==before+2);
        fail_at=0;
        CHECK("reload-retry",reload_commit(&next,path?NULL:&old.ctx)==NGX_OK);
        CHECK("reload-retry-full-drop",shared(&next)->vhost_count==3 && shared(&next)->vhost_registry_drops==2
              && binding(&next,site)->slot==NULL);
        config_free(&old); config_free(&next); pool_free(&pool);
    }
    /* A drop retried by a later reload binds once the slab has room. */
    for(path=0;path<2;path++) {
        ngx_slab_pool_t pool={0}; config_t old,next;
        config_init(&old,&pool,4,1); CHECK("retry-old-init",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
        config_init(&next,&pool,4,2); next.zone.shm.exists=path; attempts=0; fail_at=1;
        CHECK("retry-slab-failure",reload_commit(&next,path?NULL:&old.ctx)==NGX_OK
              && binding(&next,1)->slot==NULL && shared(&old)->vhost_count==1
              && shared(&old)->vhost_registry_drops==1);
        fail_at=0;
        CHECK("retry-binds",reload_commit(&next,path?NULL:&old.ctx)==NGX_OK
              && binding(&next,1)->slot!=NULL && shared(&old)->vhost_count==2
              && shared(&old)->vhost_registry_drops==1);
        config_free(&old); config_free(&next); pool_free(&pool);
    }
}
/* Implicit default capacity (`vhosts=` absent): a fresh mapping whose slab
 * cannot hold the table or a slot drops identities as a reload does and keeps
 * startup; allocation_failures() above keeps explicit capacity strict. */
static void implicit_default(void) {
    unsigned site,i;
    for(site=1;site<=6;site++) {
        ngx_slab_pool_t pool={0}; config_t c,next; unsigned before=live;
        config_init(&c,&pool,3,3); c.ctx.vhost_capacity_implicit=1; attempts=0; fail_at=site;
        CHECK("implicit-fresh-result",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==(site==1?NGX_ERROR:NGX_OK));
        fail_at=0;
        if(site==1) {
            CHECK("implicit-shctx-failure-no-leak",live==before && pool.data==NULL);
            config_free(&c); pool_free(&pool); continue;
        }
        CHECK("implicit-mapping-published",pool.data==shared(&c) && shared(&c)->vhost_capacity==3);
        if(site==2) {
            CHECK("implicit-table-failure-unpublished",shared(&c)->vhost_slots==NULL && shared(&c)->vhost_count==0);
            CHECK("implicit-table-failure-drops",shared(&c)->vhost_registry_drops==3);
            for(i=0;i<3;i++) CHECK("implicit-table-failure-unbound",binding(&c,i)->slot==NULL);
            CHECK("implicit-table-failure-live",live==before+2 && shared(&c)->sketch!=NULL);
        } else if(site<6) {
            CHECK("implicit-slot-failure-drop",shared(&c)->vhost_count==2 && shared(&c)->vhost_registry_drops==1);
            CHECK("implicit-slot-failure-unbound",binding(&c,site-3)->slot==NULL);
            for(i=0;i<3;i++) if(i!=site-3) CHECK("implicit-slot-failure-others-bound",binding(&c,i)->slot!=NULL);
            CHECK("implicit-slot-failure-live",live==before+5);
        } else {
            CHECK("implicit-sketch-optional",shared(&c)->sketch==NULL && shared(&c)->vhost_count==3
                  && shared(&c)->vhost_registry_drops==0);
        }
        /* The next configuration load retries what the fresh mapping dropped. */
        config_init(&next,&pool,3,3); next.ctx.vhost_capacity_implicit=1;
        CHECK("implicit-retry",reload_commit(&next,&c.ctx)==NGX_OK);
        CHECK("implicit-retry-binds",shared(&next)->vhost_count==3 && shared(&next)->vhost_slots!=NULL
              && shared(&next)->vhost_registry_drops==(site==2?3:site<6?1:0));
        for(i=0;i<3;i++) {
            ngx_http_cache_turbo_vhost_slot_t *s=binding(&next,i)->slot;
            CHECK("implicit-retry-bound",s!=NULL && s->identity.len==binding(&next,i)->identity.len
                  && memcmp(s->identity.data,binding(&next,i)->identity.data,s->identity.len)==0);
        }
        config_free(&c); config_free(&next); pool_free(&pool);
    }
}
static void validation_failures(void) {
    unsigned mode; ngx_slab_pool_t pool={0}; config_t old;
    config_init(&old,&pool,4,1); CHECK("validation-old-init",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
    for(mode=0;mode<4;mode++) {
        config_t c; unsigned before=live; u_char *saved;
        config_init(&c,&pool,4,2); label(&c,0,"new",3); saved=binding(&c,1)->identity.data;
        if(mode==0) binding(&c,1)->identity.len=256;
        if(mode==1) binding(&c,1)->identity.data=NULL;
        if(mode==3) binding(&c,1)->identity.len=SIZE_MAX;
        if(mode==2) { free(saved); free(binding(&c,1)); ((void **)c.pending.elts)[1]=NULL; }
        CHECK("invalid-rejected",ngx_http_cache_turbo_shm_init_zone(&c.zone,&old.ctx)==NGX_ERROR);
        CHECK("validation-before-publication",shared(&old)->vhost_count==1 && shared(&old)->vhost_registry_drops==0 && live==before);
        if(mode==1) binding(&c,1)->identity.data=saved;
        config_free(&c);
    }
    { ngx_slab_pool_t invalid_pool={0}; config_t c; config_init(&c,&invalid_pool,1025,0);
      CHECK("invalid-capacity-rejected",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==NGX_ERROR); config_free(&c);
      config_init(&c,&invalid_pool,0,0); c.ctx.vhost_capacity=SIZE_MAX;
      CHECK("capacity-arithmetic-rejected",ngx_http_cache_turbo_shm_init_zone(&c.zone,NULL)==NGX_ERROR);
      config_free(&c); pool_free(&invalid_pool); }
    config_free(&old); pool_free(&pool);
}
static void disabled_reload(void) {
    ngx_slab_pool_t pool={0}; config_t old,next,exists;
    config_init(&old,&pool,0,0);
    CHECK("disabled-init",ngx_http_cache_turbo_shm_init_zone(&old.zone,NULL)==NGX_OK);
    config_init(&next,&pool,0,0); config_init(&exists,&pool,0,0); exists.zone.shm.exists=1;
    CHECK("disabled-octx",ngx_http_cache_turbo_shm_init_zone(&next.zone,&old.ctx)==NGX_OK);
    CHECK("disabled-exists",ngx_http_cache_turbo_shm_init_zone(&exists.zone,NULL)==NGX_OK);
    CHECK("disabled-no-payload",shared(&exists)->vhost_slots==NULL
          && shared(&exists)->vhost_count==0 && shared(&exists)->vhost_registry_drops==0);
    config_free(&old); config_free(&next); config_free(&exists); pool_free(&pool);
}
static ngx_int_t other_zone_init(ngx_shm_zone_t *zone, void *data) {
    (void) zone; (void) data;
    return NGX_OK;
}
static void cycle_commit_walker(void) {
    ngx_slab_pool_t pools[4]={{0}};
    config_t old[4], next[4];
    ngx_shm_zone_t first[2], second[3];
    ngx_list_part_t tail={second,3,NULL};
    ngx_cycle_t cycle={0};
    int wrong_tag;
    unsigned i;

    for(i=0;i<4;i++) {
        config_init(&old[i],&pools[i],2,1);
        CHECK("walker-old-init",ngx_http_cache_turbo_shm_init_zone(&old[i].zone,NULL)==NGX_OK);
        config_init(&next[i],&pools[i],2,2);
        CHECK("walker-stage",ngx_http_cache_turbo_shm_init_zone(&next[i].zone,&old[i].ctx)==NGX_OK
              && next[i].ctx.vhost_commit_pending && shared(&old[i])->vhost_count==1);
        next[i].zone.tag=&ngx_http_cache_turbo_module;
        next[i].zone.init=ngx_http_cache_turbo_shm_init_zone;
    }
    first[0]=next[0].zone; first[1]=next[1].zone; first[1].tag=&wrong_tag;
    second[0]=next[2].zone; second[0].init=other_zone_init;
    second[1]=next[3].zone; second[1].data=NULL;
    second[2]=next[3].zone;
    cycle.shared_memory.part.elts=first;
    cycle.shared_memory.part.nelts=2;
    cycle.shared_memory.part.next=&tail;
    CHECK("walker-cycle-commit",ngx_http_cache_turbo_shm_init_module(&cycle)==NGX_OK);
    CHECK("walker-first-part-committed",!next[0].ctx.vhost_commit_pending
          && shared(&old[0])->vhost_count==2 && binding(&next[0],1)->slot!=NULL);
    CHECK("walker-later-part-committed",!next[3].ctx.vhost_commit_pending
          && shared(&old[3])->vhost_count==2 && binding(&next[3],1)->slot!=NULL);
    CHECK("walker-wrong-tag-excluded",next[1].ctx.vhost_commit_pending
          && shared(&old[1])->vhost_count==1 && binding(&next[1],1)->slot==NULL);
    CHECK("walker-wrong-init-excluded",next[2].ctx.vhost_commit_pending
          && shared(&old[2])->vhost_count==1 && binding(&next[2],1)->slot==NULL);
    for(i=0;i<4;i++) { config_free(&old[i]); config_free(&next[i]); pool_free(&pools[i]); }
}
/* ngx_init_cycle can abort after init_zone (e.g. a later zone or the
 * listening sockets fail) and keep the running cycle. Abort = init_zone without
 * the init_module commit, then the new configuration pool is destroyed. */
static void later_zone_failure(void) {
    ngx_slab_pool_t pa={0},pb={0}; config_t a,b,na,nb,ra,rb;
    ngx_http_cache_turbo_vhost_slot_t **table,*slot; unsigned before,i;
    config_init(&a,&pa,2,1); config_init(&b,&pb,2,1);
    CHECK("zone-a-init",ngx_http_cache_turbo_shm_init_zone(&a.zone,NULL)==NGX_OK);
    CHECK("zone-b-init",ngx_http_cache_turbo_shm_init_zone(&b.zone,NULL)==NGX_OK);
    CHECK("distinct-zones-independent",binding(&a,0)->slot!=binding(&b,0)->slot);
    table=shared(&a)->vhost_slots; slot=table[0]; slot->hits=17; before=live;
    /* The later zone fails on its capacity change, before any allocation. */
    config_init(&na,&pa,2,3); config_init(&nb,&pb,3,2); attempts=0;
    CHECK("earlier-zone-staged",ngx_http_cache_turbo_shm_init_zone(&na.zone,&a.ctx)==NGX_OK);
    CHECK("later-zone-fails",ngx_http_cache_turbo_shm_init_zone(&nb.zone,&b.ctx)==NGX_ERROR);
    CHECK("abort-earlier-zone-unpublished",shared(&a)->vhost_count==1 && shared(&a)->vhost_registry_drops==0
          && shared(&a)->vhost_slots==table && table[0]==slot);
    CHECK("abort-no-allocation",live==before && attempts==0);
    for(i=0;i<3;i++) CHECK("abort-new-bindings-unbound",binding(&na,i)->slot==NULL);
    CHECK("later-zone-unchanged",shared(&b)->vhost_count==1 && shared(&b)->vhost_registry_drops==0);
    CHECK("old-zone-binding-valid",binding(&a,0)->slot==slot && slot->hits==17
          && slot->identity.len==7 && memcmp(slot->identity.data,"vhost-0",7)==0);
    config_free(&na); config_free(&nb);  /* the aborted cycle's pool */
    CHECK("abort-locks-balanced",pa.mutex.locks==pa.mutex.unlocks && pb.mutex.locks==pb.mutex.unlocks);
    /* The next reload, with no commit in between, still starts from the
     * running cycle's registry and publishes at its own commit. */
    config_init(&ra,&pa,2,3); config_init(&rb,&pb,2,2);
    CHECK("next-reload-a",ngx_http_cache_turbo_shm_init_zone(&ra.zone,&a.ctx)==NGX_OK);
    CHECK("next-reload-b",ngx_http_cache_turbo_shm_init_zone(&rb.zone,&b.ctx)==NGX_OK);
    CHECK("next-reload-unpublished-before-commit",shared(&a)->vhost_count==1 && shared(&b)->vhost_count==1
          && shared(&a)->vhost_registry_drops==0 && live==before);
    CHECK("next-reload-commit",ngx_http_cache_turbo_vhost_commit(&ra.zone)==NGX_OK
          && ngx_http_cache_turbo_vhost_commit(&rb.zone)==NGX_OK);
    CHECK("commit-publishes",shared(&a)->vhost_count==2 && shared(&a)->vhost_registry_drops==1
          && shared(&a)->vhost_slots==table && table[0]==slot && live==before+2);
    CHECK("commit-binds-old-and-new",binding(&ra,0)->slot==slot && binding(&ra,1)->slot==table[1]
          && binding(&ra,1)->slot!=slot && binding(&ra,2)->slot==NULL);
    CHECK("commit-other-zone",shared(&b)->vhost_count==2 && shared(&b)->vhost_registry_drops==0
          && binding(&rb,0)->slot==binding(&b,0)->slot && binding(&rb,1)->slot!=NULL);
    CHECK("commit-old-binding-valid",binding(&a,0)->slot==slot && slot->hits==17);
    config_free(&a); config_free(&b); config_free(&ra); config_free(&rb); pool_free(&pa); pool_free(&pb);
}
int main(void) {
    capacities(); labels_and_reload(); reach_writer_init_failure(); capacity_changes();
    implicit_cache_headroom(); sketch_cache_headroom();
    allocation_failures(); implicit_default();
    validation_failures(); disabled_reload(); cycle_commit_walker(); later_zone_failure();
    CHECK("all-allocations-owned-and-freed",live==0);
    CHECK("all-reach-writers-destroyed",live_writers==0);
    (void) printf("registry: %u checks PASS; %u injected allocation failures; all three init paths\n",checks,failures);
    return 0;
}
