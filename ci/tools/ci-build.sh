#!/usr/bin/env bash
#
# Build nginx (or angie) with http-cache-turbo for CI.
#   ci-build.sh <flavor> <version> <mode>
#     flavor : nginx | angie         (default nginx)
#     version: upstream version      (default 1.31.1)
#     mode   : debug | nginx | asan | module | coverage | profile | hardened
#              debug    - debug build + module (default)
#              nginx    - release-ish build + module
#              asan     - static --add-module build with ASan+UBSan (no .so)
#              module   - build only the .so, skip the binary
#              coverage - gcov-instrumented .so + binary; run the runtime suite
#                         against it, then gcov/lcov the module objects.
#                         .gcno files land under objs/addon/src/; the matching
#                         .gcda are written when the instrumented nginx exits.
#                         ci/tools/coverage.sh drives build -> run -> report.
#              configure - run ./configure ONLY and stop. Produces
#                         objs/Makefile (and so ALL_INCS) without compiling
#                         anything, which is all ci/tools/lint-carve-init.sh
#                         needs to parse the module against nginx's real
#                         include set. Seconds rather than minutes, so the
#                         validation job can have a parseable tree without
#                         waiting on a build.
#              profile  - optimized (-O2) dynamic module + binary with debug
#                         symbols and frame pointers kept, for `perf record`.
#                         Same optimization level as a real release build
#                         (unlike `nginx` mode's -O1), so the profile reflects
#                         the shipped code path, not a slower unoptimized one.
#                         See ci/tools/perf-profile.sh.
#              hardened - dynamic module + binary built the way a hardened
#                         distro package is: dpkg-buildflags hardening=+all
#                         plus FORTIFY_SOURCE=3, stack-clash, full CET and
#                         -Werror=format-security, linked relro+now. Checked
#                         by ci/tools/check-hardening.sh. CT_HARDEN_DROP is a
#                         space list of exact flag words removed from that set;
#                         it exists ONLY for the check's negative controls.
#
# No hiredis: cache-turbo's L2 Redis driver is native nginx, so the build has
# no -lhiredis dependency (see memory/.../cache-turbo-module-design.md).

set -euo pipefail

MODULE_DIR="$PWD"
# shellcheck source=ci/tools/versions-env.sh
. "$MODULE_DIR/ci/tools/versions-env.sh"
load_versions_env "$MODULE_DIR/.github/versions.env"
FLAVOR="${1:-nginx}"
VERSION="${2:-${NGINX_VERSION:-1.31.1}}"
MODE="${3:-debug}"
ROOT="${BUILD_ROOT:-$PWD/.build}"
TEST_OPT="-DNGX_HTTP_CACHE_TURBO_TEST_FAULTS=1"

case "$FLAVOR" in
    nginx)
        URL="https://nginx.org/download/nginx-${VERSION}.tar.gz"
        DIR="nginx-${VERSION}"
        BINARY="nginx"
        case "$VERSION" in
            "${NGINX_MAINLINE:-}") EXPECTED_SHA256="${NGINX_MAINLINE_SHA256:-}" ;;
            "${NGINX_STABLE:-}") EXPECTED_SHA256="${NGINX_STABLE_SHA256:-}" ;;
            "${LEGACY_NGINX_VERSION:-}") EXPECTED_SHA256="${LEGACY_NGINX_VERSION_SHA256:-}" ;;
            "${OLDSTABLE_NGINX_VERSION:-}") EXPECTED_SHA256="${OLDSTABLE_NGINX_VERSION_SHA256:-}" ;;
            *) echo "no sha256 pin for nginx $VERSION" >&2; exit 2 ;;
        esac
        ;;
    angie)
        URL="https://download.angie.software/files/angie-${VERSION}.tar.gz"
        DIR="angie-${VERSION}"
        BINARY="angie"
        EXPECTED_SHA256="${ANGIE_SHA256:-}"
        ;;
    *)
        echo "unsupported flavor: $FLAVOR" >&2
        exit 2
        ;;
esac

# Only these builds need the skeleton checkout. Locally set CT_NGINX_CORE
# to its ci/nginx-core directory. Verify it before touching the build tree.
if [[ $FLAVOR == nginx && ( $VERSION == 1.22.1 || $MODE == asan ) ]]; then
    core_tmp=$(mktemp -d)
    core_tmp=$(realpath "$core_tmp")
    trap 'rm -rf -- "$core_tmp"' EXIT
    CORE_TOOLS=$(python3 "$MODULE_DIR/ci/tools/nginx_core.py" --stage "$core_tmp")
fi

mkdir -p "$ROOT"
bash "$MODULE_DIR/.github/scripts/fetch-verify.sh" \
    "$URL" "$EXPECTED_SHA256" "$ROOT/${DIR}.tar.gz"
if [ ! -d "$ROOT/$DIR" ]; then
    tar -xzf "$ROOT/${DIR}.tar.gz" -C "$ROOT"
fi

# Only the disposable legacy CI build needs these core corrections. Both
# helpers reject source drift and safely recognize an already-patched cache.
if [ "$FLAVOR" = nginx ] && [ "$VERSION" = 1.22.1 ]; then
    python3 -B "$CORE_TOOLS/legacy_tls_errors.py" "$ROOT/$DIR"
    python3 -B "$CORE_TOOLS/check_legacy_tls_errors.py" "$ROOT/$DIR"
    python3 -B "$CORE_TOOLS/legacy_http2_order.py" "$ROOT/$DIR"
fi

# The ASan single-process signal fix must never leak into a stock build
# through a shared BUILD_ROOT. Keep the same source-wide marker check even
# when the skeleton is absent. A source read error must also stop the build.
if [ "$FLAVOR" = nginx ]; then
    if [ "$MODE" = asan ]; then
        python3 -B "$CORE_TOOLS/single_process_sigmask.py" "$ROOT/$DIR"
        python3 -B "$CORE_TOOLS/check_single_process_sigmask.py" \
            --expect patched "$ROOT/$DIR"
    elif [ "$VERSION" = 1.22.1 ]; then
        python3 -B "$CORE_TOOLS/check_single_process_sigmask.py" \
            --expect pristine "$ROOT/$DIR"
    else
        python3 "$MODULE_DIR/ci/tools/nginx_core.py" --stock "$ROOT/$DIR"
    fi
fi

# ccache: cache object compiles across CI runs (50-80% compile cut on a warm
# cache). Auto-detected on PATH so a local build without ccache still works.
# nginx honors --with-cc; the base build uses the default `cc`, the asan/coverage
# branches below set a clang-specific CC, so wrap whichever compiler is in play.
# ASan/coverage flags are already in the compile hash (they live in --with-cc-opt),
# so those branches get their own cache namespace for free — no manual split.
CC="${CC:-cc}"
# CT_NO_CCACHE=1 forces the plain compiler even when ccache is installed: the
# CodeQL build tracer must see every real compiler invocation, and a ccache hit
# serves an object without running cc. The build-cache action exports it, because
# saving and restoring that cache takes longer than the compile.
if [ "${CT_NO_CCACHE:-}" != 1 ] && command -v ccache >/dev/null 2>&1; then
    WITH_CC="ccache $CC"
    # Key ccache objects by compiler CONTENT, not mtime/size. Without this a
    # cache restored onto a different runner (or after a toolchain reinstall
    # that changed the compiler mtime) is treated as stale and wholesale-missed;
    # content hashing makes the cross-run/cross-runner ccache directory that the
    # build-cache action persists actually reusable. Safe: a content mismatch
    # only ever MISSES, never serves a wrong object.
    export CCACHE_COMPILERCHECK=content
else
    WITH_CC="$CC"
fi

CC_OPT="$TEST_OPT -DNGX_DEBUG_PALLOC=1 -g3 -O0 -fno-omit-frame-pointer -funwind-tables"
LD_OPT=""
ADD_MODULE="--add-dynamic-module=$MODULE_DIR"
WITH_DEBUG="--with-debug"
# The runtime suite's client-abort fixture (ci/tools/abort_fixture.py) drives
# HTTP/2 RST_STREAM and connection close against a parked request, so every
# mode that runs the suite needs the v2 module. The two benchmark modes below
# clear it to stay neutral baselines.
WITH_HTTP2="--with-http_v2_module"
MODULE_SAN=""
case "$MODE" in
    asan)
        # Disable the UBSan sub-checks that nginx CORE trips as benign false
        # positives (so a soak under sanitizers doesn't abort on them):
        #   function          - core calls filters through a generic
        #                        ngx_*_filter_pt with a slightly different proto.
        #   nonnull-attribute - core passes NULL + len 0 to memcpy in the
        #                        proxy/upstream path.
        #   pointer-overflow  - core p +/- n arithmetic UBSan flags on buffers.
        #   alignment         - core HTTP/2 writes uint32 frame fields through
        #                        unaligned pointers (ngx_http_v2_write_uint32 on
        #                        NGX_HAVE_NONALIGNED); reached since asan mode builds
        #                        the v2 module for the abort fixture. Both compilers.
        # ASan and the rest of UBSan stay on. gcc 14 accepts -fno-sanitize=
        # nonnull-attribute (and pointer-overflow) but rejects `function`, so gcc
        # gets alignment + nonnull-attribute (the --with-debug log path
        # ngx_http_process_request_uri -> ngx_log_error_core -> ngx_sprintf_str
        # hands memcpy a NULL pointer with len 0 for an empty log arg; core-only
        # stack, src/core/ngx_string.c:586). function and pointer-overflow are
        # only added under clang (the local soak path), where they are known.
        #
        # alignment and nonnull-attribute are CORE-only exclusions: after
        # configure, asan-module-reinstrument.sh re-enables them on the
        # module's objs/addon/* objects (MODULE_SAN below), so module code stays
        # fully checked -- test_l2_restore_href_array_alignment_ubsan relies on
        # UBSan alignment catching a misaligned module refs[] access.
        SAN="$TEST_OPT -fsanitize=address,undefined -fno-sanitize=alignment,nonnull-attribute -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g3 -O1"
        # Capture first: `cc --version | grep -q` under pipefail can SIGPIPE the
        # producer when grep exits early and fail a clang match spuriously.
        # CC may carry flags (e.g. "clang -m64"): split it into words so the
        # probe runs the compiler, not a single executable named "clang -m64".
        read -ra cc_words <<<"${CC:-cc}"
        CC_VERSION="$("${cc_words[@]}" --version 2>/dev/null || true)"
        case "$CC_VERSION" in
            *[Cc][Ll][Aa][Nn][Gg]*)
            SAN="$TEST_OPT -fsanitize=address,undefined -fno-sanitize=function,nonnull-attribute,pointer-overflow,alignment -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g3 -O1"
            ;;
        esac
        CC_OPT="$SAN"
        LD_OPT="$SAN"
        MODULE_SAN="alignment,nonnull-attribute"
        # ASan needs the module linked into the binary (static), not dlopen'd.
        ADD_MODULE="--add-module=$MODULE_DIR"
        ;;
    coverage)
        # gcov instrumentation on the MODULE only. --coverage =
        # -fprofile-arcs -ftest-coverage; -O0 keeps arcs mapped 1:1 to source
        # lines (optimization folds branches and makes gcov lie). No
        # NGX_DEBUG_PALLOC / --with-debug: the pool poisoner and debug logging
        # are irrelevant to coverage and only slow the suite. TEST_FAULTS stays
        # on so the fault-injection tests (and their code paths) are counted.
        #
        # --coverage must reach BOTH the compile and link of the module's
        # objects: -ftest-coverage emits .gcno at compile, -fprofile-arcs needs
        # libgcov linked into the .so. nginx applies --with-cc-opt to every
        # object including addon/src, and --with-ld-opt to the final link, so
        # both land where they must. WITH_DEBUG cleared so the run is faster.
        CC_OPT="$TEST_OPT --coverage -g -O0 -fno-omit-frame-pointer"
        LD_OPT="--coverage"
        WITH_DEBUG=""
        ;;
    nginx)
        # Stock nginx defaults for benchmarking (ci/tools/bench.sh): the only
        # --with-cc-opt is the inert CI fault-test hook, so nginx keeps its own
        # optimization defaults (-O, i.e. -O1), with no NGX_DEBUG_PALLOC
        # poisoning and no --with-debug logging. This is not the distro's
        # hardened -O2 set — it is a neutral upstream baseline. The module stays
        # a dynamic .so; bench it with MODULE=<.so> ci/tools/bench.sh.
        #
        # -flto=auto -ffat-lto-objects: the module's 15 src/*.c are compiled
        # as separate TUs, so every cross-TU accessor (get_u16/u32/u64, put_*,
        # blob_acquire, digest_update — 2-3 instructions each) is a real call
        # on the hit path instead of inlining. Measured on 59d30b5f: .text
        # 113535 -> 112116 bytes, intra-module calls 451 -> 325 (-28%), and all
        # 48 cross-TU accessor call sites inline to zero. -ffat-lto-objects
        # keeps a non-LTO fallback object alongside the IR in each .o (a real
        # compile-time cost) but nginx's ./configure probe-compiles a handful
        # of throwaway .c files outside the LTO link graph, and the shared
        # dynamic module link mixes module objects with nginx core objects
        # built by the same --with-cc-opt/--with-ld-opt — fat objects keep
        # those non-LTO consumers linkable without a second build mode.
        CC_OPT="$TEST_OPT -flto=auto -ffat-lto-objects"
        LD_OPT="-flto=auto"
        WITH_DEBUG=""
        WITH_HTTP2=""
        ;;
    hardened)
        # dpkg-buildflags supplies the distro baseline (-O2, stack protector,
        # relro/now, ...). Its CPPFLAGS carry _FORTIFY_SOURCE=2 and -Wdate-time;
        # only fortify is taken, upgraded to 3 (-U first: a bare redefinition
        # is a warning and nginx core builds with -Werror). Every flag the task
        # requires is stated explicitly so a dpkg-buildflags that omits one
        # (e.g. -fcf-protection off amd64) cannot silently weaken the build.
        # Module and core objects share these flags, like the distro build.
        # x86-only: -fcf-protection=full is rejected by non-x86 gcc, so this
        # mode fails loudly on arm64 rather than building a weaker binary.
        command -v dpkg-buildflags >/dev/null 2>&1 || {
            echo "hardened mode needs dpkg-buildflags (dpkg-dev)" >&2; exit 2; }
        export DEB_BUILD_MAINT_OPTIONS="hardening=+all"
        h_cc="$(dpkg-buildflags --get CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-clash-protection -fcf-protection=full -Werror=format-security -O2"
        h_ld="$(dpkg-buildflags --get LDFLAGS) -Wl,-z,relro -Wl,-z,now"
        harden_filter() {
            local w d out=""
            for w in $1; do
                for d in ${CT_HARDEN_DROP:-}; do
                    [ "$w" = "$d" ] && continue 2
                done
                out="${out:+$out }$w"
            done
            printf '%s' "$out"
        }
        h_cc="$(harden_filter "$h_cc")"
        h_ld="$(harden_filter "$h_ld")"
        CC_OPT="$TEST_OPT $h_cc"
        LD_OPT="$h_ld"
        WITH_DEBUG=""
        ;;
    profile)
        # -O2 to match a real release build (bench.sh's `nginx` mode is only
        # -O1), plus -g and an explicit -fno-omit-frame-pointer so `perf
        # record`'s frame-pointer unwinder resolves the hit-path call stack
        # instead of dropping into '[unknown]'. No NGX_DEBUG_PALLOC / --with-debug
        # so nothing extra runs on the profiled path. The module stays a
        # dynamic .so; profile it with MODULE=<.so> ci/tools/perf-profile.sh.
        #
        # -flto=auto -ffat-lto-objects: same cross-TU inlining as `nginx`
        # mode above (see that comment) — the profiled build should reflect
        # the shipped code path, not a slower non-LTO one.
        CC_OPT="$TEST_OPT -g -O2 -fno-omit-frame-pointer -flto=auto -ffat-lto-objects"
        LD_OPT="-flto=auto"
        WITH_DEBUG=""
        WITH_HTTP2=""
        ;;
esac

# Legacy (1.22) and oldstable (1.26) nginx core is built with -Werror and predates newer gcc
# diagnostics: 1.22.1's ngx_http_v2_filter_module.c trips
# -Wunterminated-string-initialization on gcc 15 (a core-source warning, not
# module code). Demote ONLY that one diagnostic to a warning, ONLY for these
# two pinned versions, and ONLY when the compiler knows the option (probed; an older
# compiler neither emits the warning nor needs the flag). Everything else,
# including every module diagnostic, stays -Werror.
if { [ "$VERSION" = "${LEGACY_NGINX_VERSION:-}" ] \
        || [ "$VERSION" = "${OLDSTABLE_NGINX_VERSION:-}" ]; } \
   && echo 'int ct_probe;' | $CC -Werror -Wno-error=unterminated-string-initialization \
        -x c -fsyntax-only - >/dev/null 2>&1; then
    CC_OPT="$CC_OPT -Wno-error=unterminated-string-initialization"
fi

# mold: faster linker, auto-detected on PATH. Appended (never clobbering) so the
# asan/coverage LD_OPT flags set in the case above are preserved. -fuse-ld=mold
# is understood by both gcc and clang.
#
# SKIPPED under asan (and coverage, which links the same sanitizer-adjacent
# runtime): the sanitizer runtimes want the toolchain's own linker, and the
# build-cache action installs mold, so without this guard the ASan binary is
# silently linked by mold. Speed on a job whose whole purpose is instrumentation
# fidelity is the wrong trade -- keep the default linker there.
case "$MODE" in
    asan|coverage) ;;
    *)
        if command -v mold >/dev/null 2>&1; then
            LD_OPT="${LD_OPT:+$LD_OPT }-fuse-ld=mold"
        fi
        ;;
esac

# eatmydata: drop fsync/fdatasync on the many small object + intermediate writes
# make performs. Marginal but free; auto-detected so a local build without it is
# unaffected. Wraps only the build (make), not configure — configure is I/O-light.
MAKE="make"
if command -v eatmydata >/dev/null 2>&1; then
    MAKE="eatmydata make"
fi

# Record the exact existing configure recipe only for an admitted capture.
capture_configure() {
    if [ "${CT_COVERAGE_CONFIGURE_HOOK:-}" = 1 ]; then
        env -u OPENROUTER_API_KEY PYTHONDONTWRITEBYTECODE=1 python3 "$MODULE_DIR/ci/coverage/gate/capture.py" \
            configure "$CT_COVERAGE_CAPTURE" -- "$@"
    else
        "$@"
    fi
}

cd "$ROOT/$DIR"
capture_configure ./configure \
    --with-compat \
    --with-threads \
    $WITH_DEBUG \
    $WITH_HTTP2 \
    --with-cc="$WITH_CC" \
    --with-http_auth_request_module \
    --with-http_realip_module \
    --with-http_ssl_module \
    --with-cc-opt="$CC_OPT" \
    --with-ld-opt="$LD_OPT" \
    "$ADD_MODULE"

# configure mode stops here: objs/Makefile now exists, which is everything the
# carve-init parser needs. Compiling would add minutes and change nothing it
# reads.
if [ "$MODE" = "configure" ]; then
    printf 'tree=%s\n' "$ROOT/$DIR"
    exit 0
fi

# Scope asan mode's core-only UBSan exclusions: put the checks back on the
# module's own objects (fails the build if the Makefile cannot be rewritten).
if [ -n "$MODULE_SAN" ]; then
    bash "$MODULE_DIR/ci/tools/asan-module-reinstrument.sh" objs/Makefile "$MODULE_SAN"
fi

# Compilation database capture: configure still probes the normal compiler.
# Wrap only make's CC, outside ccache, so cache selection and compiler hashing
# stay unchanged. Each invocation writes its own file; no interception server
# or concurrent append is involved. The caller merges only after build success.
CAPTURE_MAKE_ARGS=()
if [ -n "${CT_COMPILE_COMMANDS_DIR:-}" ]; then
    printf -v capture_cc 'python3 %q' "$MODULE_DIR/ci/tools/record_compile.py"
    CAPTURE_MAKE_ARGS=("CC=$capture_cc $WITH_CC")
fi
# End compilation database capture.

if [ "$MODE" != "asan" ]; then
    # MAKE may be "eatmydata make" — must word-split.
    # shellcheck disable=SC2086
    $MAKE -j"$(nproc)" "${CAPTURE_MAKE_ARGS[@]}" modules
fi

if [ "$MODE" != "module" ]; then
    # shellcheck disable=SC2086
    $MAKE -j"$(nproc)" "${CAPTURE_MAKE_ARGS[@]}"
    printf 'binary=%s\n' "$ROOT/$DIR/objs/$BINARY"
fi

if [ "$MODE" != "asan" ]; then
    printf 'module=%s\n' "$ROOT/$DIR/objs/ngx_http_cache_turbo_module.so"
fi
