"""White-box checks for work that HTTP response tests cannot observe.

These guard specific source regressions and docs. They do not measure throughput
or replace backend integration tests. A missing function is a fixture error.
"""

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
PREFIX = "ngx_http_cache_turbo_"


def source(name):
    return (ROOT / "src" / (PREFIX + name)).read_text()


def function(file, name):
    text = source(file + ".c")
    start = text.index("\n" + PREFIX + name + "(")
    end = text.index("\n}", start)
    return re.sub(r"/\*.*?\*/", "", text[start:end], flags=re.DOTALL)


def words(s):
    return " ".join(s.split())


class Paths(unittest.TestCase):
    def test_L1_marker_store_outcome(self):
        store = function("vary", "marker_store_key")
        self.assertIn("clcf->backend->set(", store)
        self.assertNotIn(
            "(void) clcf->backend->set(",
            store,
            "A purge marker update cannot discard the shared SET result",
        )

    def test_L2_walk_allocation(self):
        purge = function("purge", "purge_auto_vary")
        for pointer in ["tp", "tp->tag.data", "tp->sscan_key.data"]:
            with self.subTest(pointer=pointer):
                branch = re.search(
                    r"if\s*\(" + re.escape(pointer) + r"\s*==\s*NULL\)\s*\{([^}]*)\}",
                    purge,
                )
                self.assertIsNotNone(branch, "Update the guard if allocation moves")
                self.assertNotIn("return NGX_OK;", branch[1])

    def test_L3_marker_retry(self):
        gate = function("vary", "vary_apply")
        fetch = function("access", "access_l2_marker_get")
        consume = function("access", "access_l2_marker_consume")
        self.assertIn("vary_marker_revalidate", gate)
        self.assertIn("backend->get(", fetch)
        self.assertIn("ctx->l2_result == NGX_ERROR", consume)
        # A per-request flag cannot throttle a second request. The condition
        # that arms the check must claim the attempt time on the shared marker.
        armed = gate.split("ctx->vary_marker_revalidate = 1;", 1)
        self.assertEqual(len(armed), 2, "vary_apply no longer arms the check")
        self.assertIn(
            "vary_marker_claim(",
            armed[0].rsplit("if (", 1)[1],
            "Age alone schedules a retry, whatever other requests just tried",
        )
        claim = function("vary", "vary_marker_claim")
        self.assertRegex(claim, r"if \(m->refresh_lock_until != 0\)")
        self.assertRegex(claim, r"m->refresh_lock_until = [^;]*ngx_current_msec")

    def test_P1_first_poll(self):
        wait = function("access", "cold_wait")
        match = re.search(
            r"^#define\s+NGX_HTTP_CACHE_TURBO_LOCK_POLL_MS\s+(\d+)",
            source("internal.h"),
            re.MULTILINE,
        )
        self.assertIsNotNone(match)
        self.assertIn("ngx_add_timer", wait)
        floor = re.search(
            r"^#define\s+NGX_HTTP_CACHE_TURBO_LOCAL_POLL_MIN_MS\s+(\d+)",
            source("access.c"),
            re.MULTILINE,
        )
        self.assertIsNotNone(floor, "Cold wait has no local first-poll floor")
        self.assertLess(int(floor[1]), 100)
        self.assertIn("NGX_HTTP_CACHE_TURBO_LOCAL_POLL_MIN_MS", wait)
        if int(match[1]) >= 100:
            self.assertNotIn(
                "delay = NGX_HTTP_CACHE_TURBO_LOCK_POLL_MS;",
                wait,
                "Cold wait still unconditionally starts at 100ms",
            )

    def test_P2_redis_payload(self):
        encode = function("redis", "redis_encode")
        store = function("redis", "redis_set")
        self.assertIn("ngx_cpymem", encode)
        self.assertFalse(
            "blobcopy" in store and "redis_encode(" in store,
            "Materialized payload is copied again into the RESP frame",
        )

    def test_P2_backoff_before_copy(self):
        for driver in ("redis", "memcached"):
            with self.subTest(driver=driver):
                body = function(driver, driver + "_set")
                before, _, _ = body.partition("ngx_http_cache_turbo_l2env_write(")
                self.assertRegex(
                    before,
                    r"backoff|store_allowed|can_store",
                    "Check peer backoff before building the value",
                )

    def test_P3_release_growth_buffers(self):
        for file, name in (("redis", "redis_fill"), ("memcached", "mc_fill")):
            with self.subTest(driver=file):
                fill = function(file, name)
                self.assertIn("c->recv", fill)
                copy = fill.find("ngx_memcpy(nbuf, op->rbuf, op->rlen)")
                if copy >= 0:
                    replace = fill.index("op->rbuf = nbuf", copy)
                    self.assertIn(
                        "ngx_pfree(",
                        fill[copy:replace],
                        "The previous full receive buffer survives until teardown",
                    )

    def test_P4_fallback_snapshot(self):
        arm = function("access", "access_l2_expired_arm")
        self.assertIn("sie_armed", arm)
        self.assertNotIn("ngx_memcpy(snap, ctx->l2_blob", arm)

    def test_P4_header_walk(self):
        # Both walks stay: one vets L2 bytes before promotion into shared L1,
        # the other vets the copy each replay reads. The extra walk measured
        # 0.04-0.33% of worker CPU per promoted request at 5-40 headers.
        promote = function("access", "access_l2")
        restore = function("module", "restore_response_prologue")
        # No build flag may compile either check out.
        self.assertNotRegex(promote + restore, r"(?m)^[ \t]*#[ \t]*if")
        check = re.search(
            r"if\s*\(\s*ngx_http_cache_turbo_blob_validate\("
            r"ctx->l2_blob,[^()]*\)\s*==\s*NGX_OK\s*\)\s*\{",
            promote,
        )
        self.assertIsNotNone(check, "L2 bytes are promoted without validation")
        # The promotion must sit inside the success block, so bad bytes miss.
        depth, end = 1, check.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(promote[end], 0)
            end += 1
        call = "ngx_http_cache_turbo_access_l2_promote_serve("
        self.assertEqual(promote.count(call), 1)
        self.assertIn(call, promote[check.end() : end])

        check = re.search(
            r"if\s*\(\s*ngx_http_cache_turbo_blob_validate\("
            r"copy,[^()]*\)\s*!=\s*NGX_OK\s*\)\s*\{\s*return NGX_ERROR;\s*\}",
            restore,
        )
        self.assertIsNotNone(check, "Replay does not reject an invalid copy")
        before = re.sub(r"/\*.*?\*/", "", restore[: check.start()], flags=re.S)
        # A statement boundary: no unbraced if, else or #if in front.
        self.assertRegex(before, r"[;{}]\s*$", "Replay check is conditional")
        self.assertEqual(
            before.count("{") - before.count("}"), 1, "Replay check is conditional"
        )
        for use in (r"\*bodyp\s*=", r"r->headers_out\b"):
            self.assertNotRegex(before, use)
            self.assertRegex(restore[check.end() :], use)

    def test_P5_tree_miss(self):
        store = function("shm", "shm_store_locked")
        for caller in ("shm_store_marker", "shm_store_if"):
            with self.subTest(caller=caller):
                path = function("shm", caller)
                self.assertIn("shm_store_locked(", path)
                if "shm_lookup(" in path:
                    self.assertNotRegex(
                        store,
                        r"if\s*\(ctn == NULL\)\s*\{\s*ctn = \w+_shm_lookup\(",
                        "A resolved miss triggers a second lookup under lock",
                    )

    def test_P5_capture_metadata(self):
        capture = function("filters", "body_filter_capture")
        self.assertIn("body_len", capture)
        self.assertNotRegex(
            capture,
            r"nbufs\s*\*\s*sizeof\(ngx_(?:chain|buf)_t\)",
            "A packed capture still pays metadata per input fragment",
        )

    def test_C4_shared_backoff(self):
        drivers = [source(file + ".c") for file in ("redis", "memcached")]
        for driver in drivers:
            self.assertIn("backoff", driver)
        self.assertLess(
            sum("free_slot->socklen = addr->socklen" in driver for driver in drivers), 2
        )

    def test_C4_numeric_families(self):
        for family in (
            ("stale_mult", "min_uses"),
            ("warm_max", "warm_rate"),
            ("l2_negative_ttl", "min_uses_window", "vary_marker_revalidate"),
        ):
            with self.subTest(family=family):
                handlers = [function("conf", name) for name in family]
                self.assertLessEqual(sum("ngx_atoi(" in code for code in handlers), 1)

    def test_C4_effective_values(self):
        for field, sites in (
            ("preset", (("conf", "merge_presets"), ("module", "effective_beta"))),
            (
                "breaker_retry_after",
                (
                    ("conf", "merge_breaker_policy_warn"),
                    ("access", "breaker_unavailable"),
                ),
            ),
        ):
            with self.subTest(field=field):
                pattern = rf"->{field}\s*[!=]=\s*NGX_CONF_UNSET\)\s*\?"
                self.assertLessEqual(
                    sum(bool(re.search(pattern, function(*site))) for site in sites), 1
                )

    def test_C5_dependencies(self):
        build = pathlib.Path(os.environ["CT_BUILD"]).resolve(strict=True)

        def pending(*options):
            result = subprocess.run(
                ["make", "-n", "-f", "objs/Makefile", *options, "modules"],
                cwd=build,
                check=True,
                text=True,
                capture_output=True,
            )
            return {
                name
                for name in ("conf.c", "module.c")
                if str(ROOT / "src" / (PREFIX + name)) in result.stdout
            }

        self.assertEqual(
            pending(), set(), "Finish the baseline build before probing dependencies"
        )
        for header in ("module.h", "internal.h"):
            with self.subTest(header=header):
                path = ROOT / "src" / (PREFIX + header)
                self.assertTrue(path.is_file())
                self.assertEqual(pending("-W", str(path)), {"conf.c", "module.c"})

    def test_C6_alias_mutation(self):
        script = (ROOT / "ci/tests/unit/check_constants.sh").read_text()
        # Run the existing diagnostic checker, including its registry regex.
        check = script.split(
            "python3 - \"$DIR/../../../src/ngx_http_cache_turbo_conf.c\" <<'PY'\n"
        )[1].split("\nPY\n")[0]
        text = source("conf.c")
        needle = "calibreweb, calibre-web, "
        self.assertEqual(text.count(needle), 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "conf.c"
            for index in (0, 1, 2):
                with self.subTest(diagnostic=index):
                    parts = text.split(needle)
                    path.write_text(
                        parts[0]
                        + ("calibreweb, " if index == 1 else needle)
                        + parts[1]
                        + ("calibreweb, " if index == 2 else needle)
                        + parts[2]
                    )
                    proc = subprocess.run(
                        ["python3", "-", str(path)],
                        input=check,
                        check=False,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(proc.returncode, int(index != 0), proc.stderr)
                    if index:
                        self.assertIn("calibre-web", proc.stderr)


class Guidance(unittest.TestCase):
    doc = words((ROOT / "README.md").read_text())

    def test_L4_round_trips(self):
        self.assertIn("auto-Vary", self.doc)
        for claim in (
            "L1 hits never touch Redis",
            "never on an L1 hit",
            "before each command",
        ):
            with self.subTest(claim=claim):
                self.assertFalse(claim in self.doc, claim)

    def test_L4_capacity(self):
        section = self.doc.split("### What `keepalive=` buys")[1].split(
            "### memcached"
        )[0]
        self.assertIn("maxclients", section)
        self.assertRegex(section, r"(?i)\bidle\b")
        self.assertRegex(section, r"(?i)\b(active|in-flight|busy)\b")

    def test_L4_zero_idle_timeout(self):
        self.assertIsNotNone(
            re.search(
                r"keepalive_timeout=0\b.{0,100}(60s|60 seconds|reject)", self.doc
            ),
            "Document zero's effect for both drivers",
        )

    def test_C1_advice(self):
        self.assertFalse(
            "`cache_turbo_vary`" in self.doc, "Unknown directive in language guidance"
        )

    def test_C3_autotune_guidance(self):
        section = self.doc.split("## What autotune actually tunes")[1].split(
            "## Full example"
        )[0]
        self.assertRegex(
            section, r"(?i)insufficient|too (?:little|few)|sparse|minimum|low traffic"
        )

    def test_C6_terms(self):
        self.assertFalse("sorted sets" in self.doc, "The tag index uses SADD and SSCAN")
        self.assertIn("SSCAN", self.doc)

    def test_C6_comments(self):
        stale = [
            "set the union of all presets",
            "both still merge to their inert defaults",
            "redis is the only driver today",
            "uncacheable. Off by default.",
            "0 = OFF (the default",
            "All four knobs (valid, beta,",
            "coerces a value < 1 up to 1",
        ]
        comments = " ".join(
            words(c.replace("*", " "))
            for name in ("module.h", "conf.c")
            for c in re.findall(r"/\*.*?\*/", source(name), re.DOTALL)
        )
        for claim in stale:
            with self.subTest(claim=claim):
                self.assertFalse(claim in comments, claim)
