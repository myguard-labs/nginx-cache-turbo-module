/* Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
typedef unsigned char u_char;
typedef uintptr_t ngx_uint_t;
typedef intptr_t ngx_int_t;
typedef intptr_t ssize_t;
typedef struct { size_t len; u_char *data; } ngx_str_t;
typedef struct { void *elts; ngx_uint_t nelts; } ngx_array_t;
typedef struct { ngx_str_t identity; void *slot; } ngx_http_cache_turbo_vhost_binding_t;
typedef struct { ngx_str_t vhost_override; } ngx_http_cache_turbo_srv_conf_t;
typedef struct { ngx_str_t server_name; } ngx_http_core_srv_conf_t;
typedef struct { ngx_uint_t admission, vhost_capacity, vhost_capacity_implicit; ngx_array_t *vhost_pending; } ngx_http_cache_turbo_zone_t;
typedef struct { void *data; void *init; } ngx_shm_zone_t;
typedef struct { int enable; ngx_shm_zone_t *shm_zone; ngx_http_cache_turbo_vhost_binding_t *vhost_binding; } ngx_http_cache_turbo_loc_conf_t;
typedef struct { void *pool; ngx_array_t *args; ngx_http_cache_turbo_srv_conf_t *scf; ngx_http_core_srv_conf_t *cscf; } ngx_conf_t;
typedef int ngx_command_t;
#define NGX_CONF_OK NULL
#define NGX_CONF_ERROR ((char *) -1)
#define NGX_ERROR -1
#define NGX_LOG_EMERG 1
#define NGX_HTTP_CACHE_TURBO_CONF_ERROR(...) NGX_CONF_ERROR
#define ngx_strncmp(a,b,n) strncmp((const char *)(a),(const char *)(b),(n))
#define ngx_strchr(a,c) strchr((const char *)(a),(c))
#define ngx_memcmp memcmp
static int ngx_http_cache_turbo_module=0;
#define ngx_http_conf_get_module_srv_conf(cf,m) vhost_get_##m(cf)
#define vhost_get_ngx_http_cache_turbo_module(cf) ((cf)->scf)
#define vhost_get_ngx_http_core_module(cf) ((cf)->cscf)
static size_t ngx_pagesize=4096;
/* Allocated storage provides struct alignment and has no declared type. */
#define POOL_BYTES 262144
static void *allocations[POOL_BYTES / 16];
static size_t used, allocation_count;
static int alloc_calls, fail_alloc, fail_push, fail_shared;
static ngx_shm_zone_t shared;
static void *ngx_pcalloc(void *pool,size_t n) {
    (void)pool;
    if (++alloc_calls==fail_alloc) return NULL;
    if (n>POOL_BYTES-used || allocation_count>=POOL_BYTES/16) abort();
    n=(n+15)&~(size_t)15;
    if (n>POOL_BYTES-used) abort();
    void *p=calloc(1,n ? n : 1);
    if (!p) return NULL;
    allocations[allocation_count++]=p;
    used+=n;
    return p;
}
static ngx_array_t *ngx_array_create(void *pool,ngx_uint_t count,size_t size) {
    (void)count;
    ngx_array_t *a=ngx_pcalloc(pool,sizeof(*a));
    if (!a) return NULL;
    a->elts=ngx_pcalloc(pool,128*size);
    return a->elts ? a : NULL;
}
static void *ngx_array_push(ngx_array_t *a) {
    if (fail_push) return NULL;
    if (a->nelts>=128) abort();
    return (char *)a->elts+a->nelts++*sizeof(void *);
}
static u_char *ngx_strlchr(u_char *s,u_char *end,u_char c) {
    while(s<end) {if(*s==c)return s;s++;}return NULL;
}
static ngx_int_t ngx_atoi(u_char *s,size_t n) {
    ngx_int_t v=0;
    if(!n)return NGX_ERROR;
    for(size_t i=0;i<n;i++) {if(s[i]<'0'||s[i]>'9'||v>1000000)return NGX_ERROR;v=v*10+s[i]-'0';}return v;
}
static ssize_t ngx_parse_size(ngx_str_t *s) {return s->len==2 && !memcmp(s->data,"1m",2) ? 1048576 : s->len==2 && !memcmp(s->data,"1k",2) ? 1024 : NGX_ERROR;}
static ngx_shm_zone_t *ngx_shared_memory_add(ngx_conf_t *cf,ngx_str_t *name,ssize_t size,void *module) {
    (void)cf;(void)name;(void)size;(void)module;return fail_shared ? NULL : &shared;
}
static void ngx_http_cache_turbo_shm_init_zone(void) {}
#include "vhost_config_impl.h"
static int checks;
#define CHECK(condition,name) do {checks++;if(!(condition)){(void)fprintf(stderr,"FAIL %s\n",name);exit(1);}} while(0)
static ngx_str_t str(const char *s) {ngx_str_t v={strlen(s),(u_char *)s};return v;}
static void reset(void) {
    while (allocation_count) {
        free(allocations[--allocation_count]);
        allocations[allocation_count]=NULL;
    }
    used=0;alloc_calls=fail_alloc=fail_push=fail_shared=0;memset(&shared,0,sizeof(shared));
}
static void test_pool_storage(void) {
    reset();
    CHECK(ngx_pcalloc(NULL,1)!=NULL,"pool-odd-allocation");
    max_align_t *aligned=ngx_pcalloc(NULL,sizeof(*aligned));
    CHECK(aligned!=NULL && (uintptr_t)aligned % _Alignof(max_align_t)==0,"pool-base-alignment");
    ngx_array_t *array=ngx_pcalloc(NULL,sizeof(*array));
    CHECK(array!=NULL && array->elts==NULL && array->nelts==0,"pool-zeroed-struct");
    array->nelts=7;
    CHECK(array->nelts==7,"pool-typed-write");
    fail_alloc=4;
    CHECK(ngx_pcalloc(NULL,1)==NULL && alloc_calls==4,"pool-injection-order");
    CHECK(array->nelts==7,"pool-oom-preserves-live-block");
    reset();
    CHECK(ngx_pcalloc(NULL,POOL_BYTES)!=NULL,"pool-exact-byte-budget");
    reset();
    CHECK(ngx_pcalloc(NULL,0)!=NULL,"pool-zero-size");
    reset();
}
static void test_zone_options(void) {
    ngx_str_t args[8];ngx_array_t arguments={args,3};ngx_http_cache_turbo_srv_conf_t scf={0};ngx_http_core_srv_conf_t cscf={0};ngx_conf_t cf={NULL,&arguments,&scf,&cscf};
    reset();CHECK(ngx_http_cache_turbo_create_srv_conf(&cf)!=NULL,"server-conf-create");
    reset();fail_alloc=1;CHECK(ngx_http_cache_turbo_create_srv_conf(&cf)==NULL,"server-conf-oom");
    args[0]=str("cache_turbo_zone");args[1]=str("name=main");args[2]=str("1m");
    const char *valid[]={"vhosts=0","vhosts=1","vhosts=64","vhosts=1024","vhosts=0001"};int capacities[]={0,1,64,1024,1};
    reset();CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)==NGX_CONF_OK,"default-parse");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->vhost_capacity==64,"default64");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->vhost_capacity_implicit==1,"default-implicit");
    for(int i=0;i<5;i++){reset();arguments.nelts=4;args[3]=str(valid[i]);CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)==NGX_CONF_OK,"capacity-valid");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->vhost_capacity==(ngx_uint_t)capacities[i],"capacity-exact");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->vhost_capacity_implicit==0,"explicit-capacity");}
    const char *bad[]={"vhosts=1025","vhosts=-1","vhosts=","vhosts=1x","vhosts=999999999999999999999","vhosts=+1","unknown=x","admission=maybe","admission=xx","admission=xxx","foo"};
    for(int i=0;i<11;i++){reset();args[3]=str(bad[i]);CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,i==0?"upperbound1025":"bad-option");}
    reset();arguments.nelts=5;args[3]=str("vhosts=1");args[4]=str("vhosts=2");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"duplicate-vhosts");
    reset();args[3]=str("admission=on");args[4]=str("admission=off");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"duplicate-admission");
    for(int order=0;order<2;order++){reset();args[3]=str(order?"admission=off":"vhosts=1");args[4]=str(order?"vhosts=1":"admission=on");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)==NGX_CONF_OK,"option-order");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->admission==(ngx_uint_t)!order,"admission-exact");CHECK(((ngx_http_cache_turbo_zone_t *)shared.data)->vhost_capacity_implicit==0,"explicit-any-order");}
    reset();arguments.nelts=3;args[1]=str("");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"empty-zone");args[1]=str("main");args[2]=str("bad");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"bad-size");args[2]=str("1k");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"small-zone");args[2]=str("1m");args[1]=str("other=main");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)==NGX_CONF_OK,"legacy-equals-name");args[1]=str("main");
    reset();fail_alloc=1;CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"zone-oom");reset();fail_shared=1;CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"shared-add-failure");reset();shared.data=&scf;CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"duplicate-zone");
}

static void test_identity_bindings(void) {
    ngx_str_t args[8];ngx_array_t arguments={args,3};ngx_http_cache_turbo_srv_conf_t scf={0};ngx_http_core_srv_conf_t cscf={0};ngx_conf_t cf={NULL,&arguments,&scf,&cscf};
    char longname[257];memset(longname,'a',256);longname[256]=0;
    const char *override_bad[]={"","$host","literal$dollar",longname};
    for(int i=0;i<4;i++){scf.vhost_override=(ngx_str_t){0};args[1]=str(override_bad[i]);CHECK(ngx_http_cache_turbo_vhost(&cf,NULL,&scf)!=NGX_CONF_OK,i==1?"variable-rejected":"override-invalid");}
    longname[255]=0;scf.vhost_override=(ngx_str_t){0};args[1]=str(longname);CHECK(ngx_http_cache_turbo_vhost(&cf,NULL,&scf)==NGX_CONF_OK,"override255");CHECK(ngx_http_cache_turbo_vhost(&cf,NULL,&scf)!=NGX_CONF_OK,"override-duplicate");
    ngx_http_cache_turbo_zone_t zone={0};ngx_shm_zone_t shm={&zone,NULL};ngx_http_cache_turbo_loc_conf_t loc={0};
    reset();loc.vhost_binding=(void *)1;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding==NULL,"cache-off");loc.enable=1;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK,"no-cache-zone");loc.shm_zone=&shm;shm.data=NULL;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK,"unresolved-forward-reference");shm.data=&zone;
    longname[255]='a';cscf.server_name=str(longname);scf.vhost_override=(ngx_str_t){0};CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding==NULL,"disabled0-skips-automatic-bound");zone.vhost_capacity=64;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK,"automatic256-rejected");longname[255]=0;cscf.server_name=str(longname);CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK,"automatic255");
    const char *identities[]={"mixed.example","mixed.examplf","*.mixed.example","~^MiXeD[.]example$",""};
    for(int i=0;i<5;i++){cscf.server_name=str(identities[i]);CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK,"canonical-collect");CHECK(loc.vhost_binding->identity.len==strlen(identities[i]) && !memcmp(loc.vhost_binding->identity.data,identities[i],strlen(identities[i])),"canonical-own-server");CHECK(loc.vhost_binding->slot==NULL,"pending-slot-null");ngx_http_cache_turbo_vhost_binding_t *b=loc.vhost_binding;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding==b,"dedup-exact");}
    scf.vhost_override=str("manual");CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding->identity.len==6 && !memcmp(loc.vhost_binding->identity.data,"manual",6),"override-wins");
    for(int failure=1;failure<=3;failure++){reset();zone.vhost_pending=NULL;fail_alloc=failure;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK,"pending-oom");CHECK(loc.vhost_binding==NULL,"oom-destination-null");}
    reset();zone.vhost_pending=NULL;fail_push=1;CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK,"pending-push-oom");CHECK(loc.vhost_binding==NULL,"push-destination-null");
}

static void test_utf8_labels(void) {
    ngx_str_t args[8];ngx_array_t arguments={args,3};ngx_http_cache_turbo_srv_conf_t scf={0};ngx_http_core_srv_conf_t cscf={0};ngx_conf_t cf={NULL,&arguments,&scf,&cscf};
    /* Valid: ASCII, 2/3/4-byte forms and the U+10FFFF / U+E000 edges. */
    const char *good[]={"plain","bar\xc3\xa9","\xe2\x82\xac","\xf0\x9f\x98\x80","\xf4\x8f\xbf\xbf","\xee\x80\x80","a\\\"b\n"};
    /* Invalid: Latin-1 byte, overlong, surrogates, above U+10FFFF, truncated,
     * stray continuation and the never-valid lead bytes. */
    const char *bad[]={"\xe9","x\xe9y","\xc0\xaf","\xc1\xbf","\xe0\x80\xaf","\xed\xa0\x80","\xed\xbf\xbf","\xf4\x90\x80\x80","\xf5\x80\x80\x80","\xe2\x82","\xf0\x9f\x98","\x80","\xc3\x28","\xff"};
    for(unsigned i=0;i<sizeof(good)/sizeof(*good);i++){
        CHECK(ngx_http_cache_turbo_utf8_valid((u_char *)good[i],strlen(good[i]))==1,"utf8-valid");
        reset();arguments.nelts=3;args[0]=str("cache_turbo_zone");args[1]=str(good[i]);args[2]=str("1m");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)==NGX_CONF_OK,"zone-utf8-accepted");
    }
    for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){
        CHECK(ngx_http_cache_turbo_utf8_valid((u_char *)bad[i],strlen(bad[i]))==0,"utf8-invalid");
        reset();arguments.nelts=3;args[0]=str("cache_turbo_zone");args[1]=str(bad[i]);args[2]=str("1m");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"zone-utf8-rejected");
    }
    reset();args[1]=str("name=bar\xe9");CHECK(ngx_http_cache_turbo_zone(&cf,NULL,NULL)!=NGX_CONF_OK,"zone-name-option-utf8-rejected");
    ngx_http_cache_turbo_zone_t zone={0};ngx_shm_zone_t shm={&zone,NULL};ngx_http_cache_turbo_loc_conf_t loc={0};
    zone.vhost_capacity=64;loc.enable=1;loc.shm_zone=&shm;
    reset();scf.vhost_override=str("bar\xe9");cscf.server_name=str("ok.example");CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK && zone.vhost_pending==NULL,"override-utf8-rejected");
    reset();scf.vhost_override=(ngx_str_t){0};cscf.server_name=str("\xed\xa0\x80.example");CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)!=NGX_CONF_OK && zone.vhost_pending==NULL,"server-name-utf8-rejected");
    reset();cscf.server_name=str("bar\xc3\xa9.example");CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding->identity.len==13 && !memcmp(loc.vhost_binding->identity.data,"bar\xc3\xa9.example",13),"server-name-utf8-byte-exact");
    reset();zone.vhost_pending=NULL;zone.vhost_capacity=0;cscf.server_name=str("\xe9");CHECK(ngx_http_cache_turbo_vhost_collect(&cf,&loc)==NGX_CONF_OK && loc.vhost_binding==NULL,"disabled-skips-utf8");
}

int main(void) {
    test_pool_storage();
    test_zone_options();
    test_identity_bindings();
    test_utf8_labels();
    reset();
    return printf("vhost config: %d checks passed\n",checks) < 0 ? 1 : 0;
}
