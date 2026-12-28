# C-level unit tests for the cache-turbo shm node state machine.
#
#   make check     extract + build + run under ASan/UBSan (the default gate)
#   make run       build + run without sanitizers
#   make clean
#
# NGINX_SRC points at an extracted nginx tree; ngx_rbtree.c and ngx_queue.h are
# compiled from it verbatim rather than faked, so node lifetime and rebalance
# behaviour under test are the real thing (and a use-after-free is a real ASan
# report, not a silent read out of a still-mapped fake arena).

# Resolve everything against THIS Makefile's directory, not the caller's cwd.
# `make -C ci/tests/unit` from the repo root would otherwise resolve a relative
# NGINX_SRC against ci/tests/unit/, and a caller passing a repo-root-relative path
# (as .github/workflows/build-test.yml does) would resolve it against the wrong
# base -- which is exactly how the first CI run failed with
# "layout_check.c:18: fatal error: ngx_config.h: No such file or directory"
# while `make check` from inside ci/tests/unit passed.
HERE := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
REPO := $(abspath $(HERE)/../../..)

NGINX_VERSION ?= 1.31.1
NGINX_SRC     ?= $(REPO)/.build/nginx-$(NGINX_VERSION)/src
NGINX_OBJS    ?= $(REPO)/.build/nginx-$(NGINX_VERSION)/objs

# A caller-supplied relative path is relative to the REPO ROOT (the natural base
# for a CI `run:` block), so make it absolute here rather than silently failing.
override NGINX_SRC  := $(abspath $(if $(filter /%,$(NGINX_SRC)),$(NGINX_SRC),$(REPO)/$(NGINX_SRC)))
override NGINX_OBJS := $(abspath $(if $(filter /%,$(NGINX_OBJS)),$(NGINX_OBJS),$(REPO)/$(NGINX_OBJS)))

CC      ?= cc
CFLAGS  ?= -O1 -g -std=c99 -Wall -Wextra -Werror -Wno-unused-parameter
SAN      = -fsanitize=address,undefined -fno-omit-frame-pointer \
           -fno-sanitize-recover=all
COVERAGE_FLAGS ?=
# C1: test_shm_state.c drives the blob refcount from real threads, and the shim's
# ngx_shmtx_* are a real pthread mutex, so this TU needs -pthread at compile AND
# link. TSAN is the second sanitizer axis it unlocked: ASan proves the blob is
# freed exactly once, TSan proves the refcount that decides so is race-free.
# They cannot be combined in one binary, hence a separate target.
PTHREAD  = -pthread
TSAN     = -fsanitize=thread -fno-omit-frame-pointer -g

# The test TU uses ONLY the mirrored declarations in ngx_shim_shm.h (-I.), while
# ngx_rbtree.c and layout_check.c compile against the genuine nginx headers
# (-I$(NGINX_SRC)/core -I$(NGINX_OBJS)). Keeping the include paths apart is what
# stops ngx_core.h leaking into the test TU and colliding with the shim.
INCS_TEST = -I$(HERE)
INCS_NGX  = -I$(NGINX_SRC)/core -I$(NGINX_SRC)/event -I$(NGINX_SRC)/os/unix \
            -I$(NGINX_OBJS)

GEN = $(HERE)/generated_shm.inc
SHM_SKIP_STAMP = $(HERE)/generated_shm.skip
SHM_TEST_CPPFLAGS :=
ifeq ($(SHM_PAHOLE_OLD_TOOL_SKIP),1)
SHM_TEST_CPPFLAGS := -DSHM_PAHOLE_OLD_TOOL_SKIP=1
endif

# frame_scan() (S231-L2-FRAMEQUAD) needs no nginx source tree at all -- it
# compiles the shared fuzz slice (ci/fuzz/generated_parser.inc, produced by
# ci/fuzz/extract_parser.sh from src/ngx_http_cache_turbo_redis.c) against
# ci/fuzz/ngx_shim.h's minimal nginx surface, the same production-code-no-copy
# approach as test_shm_state.c uses for the real nginx headers. It legitimately
# leaves several sibling functions in that shared slice unused (this test only
# exercises frame_scan()), hence -Wno-unused-function only for this target.
FUZZ_DIR    = $(HERE)/../../fuzz
FRAME_GEN   = $(FUZZ_DIR)/generated_parser.inc
MC_GEN      = $(FUZZ_DIR)/generated_mc_parser.inc
SITEMAP_GEN = $(FUZZ_DIR)/generated_sitemap.inc
SITEMAP_GZ_GEN = $(FUZZ_DIR)/generated_sitemap_gz.inc

.PHONY: all test check run clean
.PHONY: check-shm check-shm-rbtree check-shm-obj check-shm-link
.PHONY: check-frame-scan check-mc-parse check-ae-class-guard check-sitemap
.PHONY: check-crawl-lease check-crawl-pace check-crawl-read check-fetch-burst check-fetch-head
.PHONY: check-crawl-read-thr check-crawl-read-nothr
.PHONY: run-shm run-shm-rbtree run-shm-obj run-shm-link
.PHONY: run-frame-scan run-mc-parse run-ae-class-guard
.PHONY: tsan tsan-rbtree tsan-obj tsan-link
.PHONY: extract layout-check extract-frame-scan extract-mc-parse extract-sitemap

all: check

test: check

check: check-shm check-frame-scan check-mc-parse check-ae-class-guard check-sitemap \
       check-crawl-lease check-crawl-pace check-crawl-read check-fetch-burst check-fetch-head

check-shm: check-shm-rbtree check-shm-obj check-shm-link
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_shm_state.san

check-shm-rbtree: extract layout-check
	@$(CC) $(CFLAGS) $(SAN) $(INCS_NGX) -c $(NGINX_SRC)/core/ngx_rbtree.c \
	    -o $(HERE)/ngx_rbtree.san.o

check-shm-obj: extract
	@$(CC) $(CFLAGS) $(SAN) $(PTHREAD) $(COVERAGE_FLAGS) $(INCS_TEST) $(SHM_TEST_CPPFLAGS) -c $(HERE)/test_shm_state.c \
	    -o $(HERE)/test_shm_state.san.o

check-shm-link: check-shm-rbtree check-shm-obj
	@$(CC) $(SAN) $(PTHREAD) $(COVERAGE_FLAGS) $(HERE)/test_shm_state.san.o $(HERE)/ngx_rbtree.san.o -o $(HERE)/test_shm_state.san

check-frame-scan: extract-frame-scan
	@$(CC) $(CFLAGS) -Wno-unused-function $(SAN) -I$(FUZZ_DIR) \
	    -o $(HERE)/test_frame_scan.san $(HERE)/test_frame_scan.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_frame_scan.san

check-mc-parse: extract-mc-parse
	@$(CC) $(CFLAGS) -Wno-unused-function $(SAN) -I$(FUZZ_DIR) \
	    -o $(HERE)/test_mc_parse.san $(HERE)/test_mc_parse.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_mc_parse.san

# WS-EXTRACTOR: the sitemap <loc> extractor is sliced whole (minus its three
# #include lines) from src/ngx_http_cache_turbo_sitemap.c by
# ci/fuzz/extract_sitemap.sh and compiled against ci/fuzz/ngx_shim_sitemap.h,
# which includes the shipped header, so the caps and codes cannot drift.
# WS-GZIP: the same script slices the gzip helper (sitemap_gz.c) into
# generated_sitemap_gz.inc; test_sitemap_gz.c links -lz, the helper's only
# dependency.
check-sitemap: extract-sitemap
	@$(CC) $(CFLAGS) $(SAN) -I$(FUZZ_DIR) \
	    -o $(HERE)/test_sitemap.san $(HERE)/test_sitemap.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_sitemap.san
	@$(CC) $(CFLAGS) $(SAN) -I$(FUZZ_DIR) \
	    -o $(HERE)/test_sitemap_gz.san $(HERE)/test_sitemap_gz.c -lz
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_sitemap_gz.san

# WS-CRAWL-REELECT-INFLIGHT-REARM / WS-FETCH-BURST-YIELD: test_crawl_lease.c
# and test_fetch_burst.c include src/ngx_http_cache_turbo_crawl.c and _fetch.c
# whole (their static code is under test) and compile against the configured
# tree's real headers: the include list is objs/Makefile's own ALL_INCS,
# relative to the nginx root (the parent of NGINX_OBJS). The tree's
# ngx_rbtree.c (timers), ngx_palloc.c, ngx_alloc.c and ngx_array.c (pools)
# and, for the burst test, ngx_event_posted.c (the posted queues the event
# loop drains) are linked in, never faked.
UNIT_NGX_ROOT = $(abspath $(NGINX_OBJS)/..)
UNIT_NGX_INCS = $(shell sed -n '/^ALL_INCS/,/^$$/p' $(NGINX_OBJS)/Makefile \
                    | tr -d '\\' | sed 's/^ALL_INCS *=//')
UNIT_NGX_CORE = $(addprefix $(NGINX_SRC)/,core/ngx_rbtree.c \
                    core/ngx_palloc.c core/ngx_array.c os/unix/ngx_alloc.c)
UNIT_CRAWL_CORE = $(UNIT_NGX_CORE) $(NGINX_SRC)/event/ngx_event_posted.c \
                  $(REPO)/src/ngx_http_cache_turbo_sitemap.c
UNIT_NGX_CC   = cd $(UNIT_NGX_ROOT) && $(CC) -O1 -g -Wall -Wextra -Werror \
                    -Wno-unused-parameter $(SAN) $(UNIT_NGX_INCS)

.PHONY: unit-ngx-tree
unit-ngx-tree:
	@test -f $(NGINX_OBJS)/Makefile || { \
	    echo "no configured nginx tree at $(NGINX_OBJS)" >&2; exit 1; }

check-crawl-lease: unit-ngx-tree
	@$(UNIT_NGX_CC) -o $(HERE)/test_crawl_lease.san \
	    $(HERE)/test_crawl_lease.c $(UNIT_CRAWL_CORE)
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_crawl_lease.san

# CT-CRAWL-RATE-MINUSES: the request rate all crawls share, on a simulated
# clock, and the mark of its page requests; ngx_string.c reads the page URLs.
# Use the same gzip feature guard as the test and the linked inflate helper.
check-crawl-pace: unit-ngx-tree
	@libz=$$(printf '%s\n' '#if (NGX_HTTP_CACHE_TURBO_GUNZIP)' '-lz' '#endif' \
	    | ($(UNIT_NGX_CC) -E -P -x c -imacros ngx_config.h \
	        -imacros $(REPO)/src/ngx_http_cache_turbo_sitemap.h -)) && \
	    $(UNIT_NGX_CC) -o $(HERE)/test_crawl_pace.san \
	    $(HERE)/test_crawl_pace.c $(UNIT_CRAWL_CORE) \
	    $(REPO)/src/ngx_http_cache_turbo_sitemap_gz.c \
	    $(NGINX_SRC)/core/ngx_string.c $(NGINX_SRC)/core/ngx_list.c $$libz
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_crawl_pace.san

# WS-PATH-READ-OFF-LOOP: the path-form read through the aio thread pool;
# ngx_string.c formats the captured log lines. Built twice: as configured
# (--with-threads) and with NGX_THREADS=0 (the inline read only).
check-crawl-read: check-crawl-read-thr check-crawl-read-nothr

check-crawl-read-thr: unit-ngx-tree
	@$(UNIT_NGX_CC) -o $(HERE)/test_crawl_read.san $(HERE)/test_crawl_read.c \
	    $(UNIT_CRAWL_CORE) $(NGINX_SRC)/core/ngx_string.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_crawl_read.san

check-crawl-read-nothr: unit-ngx-tree
	@$(UNIT_NGX_CC) -DNGX_THREADS=0 -o $(HERE)/test_crawl_read_nothr.san \
	    $(HERE)/test_crawl_read.c $(UNIT_CRAWL_CORE) \
	    $(NGINX_SRC)/core/ngx_string.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_crawl_read_nothr.san

check-fetch-burst: unit-ngx-tree
	@$(UNIT_NGX_CC) -o $(HERE)/test_fetch_burst.san \
	    $(HERE)/test_fetch_burst.c $(HERE)/test_fetch_burst_stubs.c \
	    $(UNIT_NGX_CORE) $(NGINX_SRC)/event/ngx_event_posted.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_fetch_burst.san

# WS-FETCH-1XX: the response head phases run the tree's real
# ngx_http_parse.c and ngx_string.c; the stubs file drops their stubs.
check-fetch-head: unit-ngx-tree
	@$(UNIT_NGX_CC) -DTEST_FETCH_LINK_PARSERS -o $(HERE)/test_fetch_head.san \
	    $(HERE)/test_fetch_head.c $(HERE)/test_fetch_burst_stubs.c \
	    $(UNIT_NGX_CORE) $(NGINX_SRC)/event/ngx_event_posted.c \
	    $(NGINX_SRC)/http/ngx_http_parse.c $(NGINX_SRC)/core/ngx_string.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_fetch_head.san

check-ae-class-guard:
	@$(CC) $(CFLAGS) $(SAN) -o $(HERE)/test_ae_class_guard.san \
	    $(HERE)/test_ae_class_guard.c
	@ASAN_OPTIONS=detect_leaks=1 $(HERE)/test_ae_class_guard.san

run: run-shm run-frame-scan run-mc-parse run-ae-class-guard

run-shm: run-shm-rbtree run-shm-obj run-shm-link
	@$(HERE)/test_shm_state

run-shm-rbtree: extract layout-check
	@$(CC) $(CFLAGS) $(INCS_NGX) -c $(NGINX_SRC)/core/ngx_rbtree.c -o $(HERE)/ngx_rbtree.o

run-shm-obj: extract
	@$(CC) $(CFLAGS) $(PTHREAD) $(INCS_TEST) $(SHM_TEST_CPPFLAGS) -c $(HERE)/test_shm_state.c -o $(HERE)/test_shm_state.o

run-shm-link: run-shm-rbtree run-shm-obj
	@$(CC) $(PTHREAD) $(HERE)/test_shm_state.o $(HERE)/ngx_rbtree.o -o $(HERE)/test_shm_state

run-frame-scan: extract-frame-scan
	@$(CC) $(CFLAGS) -Wno-unused-function -I$(FUZZ_DIR) \
	    -o $(HERE)/test_frame_scan $(HERE)/test_frame_scan.c
	@$(HERE)/test_frame_scan

run-mc-parse: extract-mc-parse
	@$(CC) $(CFLAGS) -Wno-unused-function -I$(FUZZ_DIR) \
	    -o $(HERE)/test_mc_parse $(HERE)/test_mc_parse.c
	@$(HERE)/test_mc_parse

run-ae-class-guard:
	@$(CC) $(CFLAGS) -o $(HERE)/test_ae_class_guard $(HERE)/test_ae_class_guard.c
	@$(HERE)/test_ae_class_guard

# C1: the same suite under ThreadSanitizer. The blob refcount is the one piece
# of shm state mutated OUTSIDE the zone mutex, so a lost `ngx_atomic_` on it is
# invisible to ASan (the free still happens once per run on an unloaded box) and
# obvious to TSan. halt_on_error=1 so the first race fails the build instead of
# scrolling past; TSan's own exit code is non-zero on a report either way.
tsan: tsan-rbtree tsan-obj tsan-link
	@TSAN_OPTIONS=halt_on_error=1 $(HERE)/test_shm_state.tsan

tsan-rbtree: extract layout-check
	@$(CC) $(CFLAGS) $(TSAN) $(INCS_NGX) -c $(NGINX_SRC)/core/ngx_rbtree.c \
	    -o $(HERE)/ngx_rbtree.tsan.o

tsan-obj: extract
	@$(CC) $(CFLAGS) $(TSAN) $(PTHREAD) $(INCS_TEST) $(SHM_TEST_CPPFLAGS) -c $(HERE)/test_shm_state.c \
	    -o $(HERE)/test_shm_state.tsan.o

tsan-link: tsan-rbtree tsan-obj
	@$(CC) $(TSAN) $(PTHREAD) $(HERE)/test_shm_state.tsan.o $(HERE)/ngx_rbtree.tsan.o \
	    -o $(HERE)/test_shm_state.tsan

extract-frame-scan: $(FRAME_GEN)

$(FRAME_GEN): $(REPO)/src/ngx_http_cache_turbo_redis.c $(FUZZ_DIR)/ngx_shim.h $(FUZZ_DIR)/extract_parser.sh
	@$(FUZZ_DIR)/extract_parser.sh

extract-mc-parse: $(MC_GEN)

$(MC_GEN): $(REPO)/src/ngx_http_cache_turbo_memcached.c $(FUZZ_DIR)/ngx_shim_mc.h $(FUZZ_DIR)/extract_mc_parser.sh
	@$(FUZZ_DIR)/extract_mc_parser.sh

extract-sitemap: $(SITEMAP_GEN) $(SITEMAP_GZ_GEN)

$(SITEMAP_GEN): $(REPO)/src/ngx_http_cache_turbo_sitemap.c $(REPO)/src/ngx_http_cache_turbo_sitemap_gz.c $(REPO)/src/ngx_http_cache_turbo_sitemap.h $(FUZZ_DIR)/ngx_shim_sitemap.h $(FUZZ_DIR)/extract_sitemap.sh
	@$(FUZZ_DIR)/extract_sitemap.sh

$(SITEMAP_GZ_GEN): $(SITEMAP_GEN)
	@test -f $@ || $(FUZZ_DIR)/extract_sitemap.sh

# Static-asserts the mirrored structs against the real nginx headers. Drift here
# would otherwise be silent memory corruption at run time, not a build error.
layout-check:
	@$(CC) $(CFLAGS) $(INCS_NGX) -c $(HERE)/layout_check.c -o $(HERE)/layout_check.o
	@echo "✓ nginx struct layouts match the mirrored declarations"

extract: $(GEN)

# ⚠ module.c is a prerequisite too: O4.2 slices the breaker's origin-failure
# predicate out of it by marker. Without it listed here, editing that predicate
# leaves a STALE generated_shm.inc in place and the suite silently tests the
# previous copy -- a mutation of the production predicate then "passes",
# which is exactly how a negative control ends up guarding nothing.
# access.c is a prerequisite for the same reason since MAINT-SPLIT step F: the
# O4.3 pre-origin gate canary is a CALL-SITE invariant checked against the
# access handler, which now lives there. Dropping the latch without this listed
# would leave a stale .inc and the canary unrun.
$(GEN): $(REPO)/src/ngx_http_cache_turbo_shm.c $(REPO)/src/ngx_http_cache_turbo_module.h $(REPO)/src/ngx_http_cache_turbo_internal.h $(REPO)/src/ngx_http_cache_turbo_module.c $(REPO)/src/ngx_http_cache_turbo_access.c $(REPO)/src/ngx_http_cache_turbo_filters.c $(REPO)/src/ngx_http_cache_turbo_match.c $(REPO)/src/ngx_http_cache_turbo_blob.c \
        $(REPO)/src/ngx_http_cache_turbo_swr.c $(HERE)/extract_shm.sh
	@$(HERE)/extract_shm.sh

# extract_shm.sh leaves $(SHM_SKIP_STAMP) behind when it took the typed
# old-pahole SKIP (the layout check was NOT RUN) yet still wrote $(GEN), which
# Make would then treat as up to date. Unless the caller opts into the skip
# again (SHM_PAHOLE_OLD_TOOL_SKIP=1, the pre-commit hook's auto mode), a stamped
# $(GEN) is always rebuilt so a strict run re-measures the layout. The
# skipped include also checks the compiler flag in case it is published
# after Make has inspected the stamp.
ifneq ($(SHM_PAHOLE_OLD_TOOL_SKIP),1)
ifneq ($(wildcard $(SHM_SKIP_STAMP)),)
.PHONY: shm-skip-stamped
$(GEN): shm-skip-stamped
shm-skip-stamped: ;
endif
endif

clean:
	@rm -f $(HERE)/test_shm_state $(HERE)/test_shm_state.san $(HERE)/*.o $(GEN) $(SHM_SKIP_STAMP)
	@rm -f $(HERE)/test_shm_state.tsan $(HERE)/test_shm_state.san.gcno $(HERE)/test_shm_state.san.gcda
	@rm -f $(HERE)/test_frame_scan $(HERE)/test_frame_scan.san $(HERE)/test_fetch_burst.san $(HERE)/test_fetch_head.san
	@rm -f $(HERE)/test_mc_parse $(HERE)/test_mc_parse.san $(HERE)/test_crawl_lease.san $(HERE)/test_crawl_pace.san $(HERE)/test_crawl_read.san $(HERE)/test_crawl_read_nothr.san
	@rm -f $(HERE)/test_sitemap.san $(HERE)/test_sitemap_gz.san $(SITEMAP_GEN) $(SITEMAP_GZ_GEN)
