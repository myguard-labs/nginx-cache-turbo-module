"""Self-tests: the HARD-L2 matrix's case table and red/green classifier
(ci/tools/areas/hostile_l2.py).  The runtime oracle itself is exercised by the
matrix's CTRL-PLANTED-FRESH negative control on every run."""

import http.client
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from areas import hostile_l2 as hl

CASES = hl.build_cases()
IDS = [c.id for c in CASES]


def test_case_ids_unique_and_stable() -> None:
    assert len(IDS) == len(set(IDS))
    assert all(i == i.upper() and " " not in i for i in IDS)


COMMON = ["LEN-NEG2", "LEN-NONDIGIT", "LEN-OVER-INT64", "TYPE-ERR",
          "TYPE-NULLARR", "TYPE-RESP3-NULL", "TYPE-PUSH", "TYPE-MAP", "TRAIL",
          "TRAIL-LATE", "CRLF-SPLIT", "DRIP", "CLOSE-MID", "RST-MID", "NEVER"]


@pytest.mark.parametrize("fam", ["GET", "SET", "LOCK", "AUTH", "SELECT",
                                 "DEL", "SCAN", "SSCAN"])
def test_every_listed_family_present(fam: str) -> None:
    want = COMMON + (["LEN-OVER-MAX"] if fam != "AUTH" and fam != "SELECT"
                     else [])
    # DEL's own reply is an integer: it gets the simple-string wrong type.
    want.append("TYPE-SIMPLE" if fam in ("GET", "DEL") else "TYPE-INT")
    if fam in ("SCAN", "SSCAN"):
        want += ["TYPE-NIL", "CURSOR-NONDIGIT", "CURSOR-EMPTY",
                 "CURSOR-OVER-U64", "CURSOR-U64-MAX", "KEYS-NOT-ARRAY",
                 "KEYS-BADLEN", "ARRAY-3", "CURSOR-LEN-21",
                 "KEY-LEN-OVER-PAGE"]
    if fam == "LOCK":
        want += ["TYPE-BULK", "HELD-NIL", "ACQUIRED-OK", "PLUS-QUEUED",
                 "PLUS-OKX"]
    missing = [w for w in want if f"{fam}-{w}" not in IDS]
    assert not missing, missing
    assert "AUTH-EARLY-HIT" in IDS


def test_memcached_cases_present() -> None:
    want = {"MCGET-SERVER-ERROR", "MCGET-CLIENT-ERROR", "MCGET-BYTES-NEG",
            "MCGET-BYTES-OVER-INT64", "MCGET-FLAGS-OVER-U32",
            "MCGET-FLAGS-NONDIGIT", "MCGET-VALUE-KEY-MISMATCH",
            "MCGET-HIT-THEN-TRAIL", "MCGET-TRAIL", "MCGET-TRAIL-LATE",
            "MCSET-SERVER-ERROR", "MCSET-CLIENT-ERROR", "MCSET-NOT-STORED",
            "MCSET-TRAIL", "MCSET-TRAIL-LATE", "CTRL-MC-PLANTED-FRESH",
            "CTRL-MC-FLAGS-U32-MAX", "MCGET-FLAGS-HUGE",
            "GET-DRIP-REARM", "MCGET-DRIP-REARM", "CTRL-REARM-DRIP-INSIDE",
            "CTRL-MC-REARM-DRIP-INSIDE"}
    assert not want - set(IDS), want - set(IDS)
    for c in CASES:
        assert c.family in hl._FAMILY_LOC, c.id
        assert (c.family in hl.MC_FAMILIES) == c.id.startswith(
            ("MC", "CTRL-MC")), c.id


def test_drip_bytes_stay_clear_of_the_deadline() -> None:
    """The plain DRIP cases must not land a byte near the deadline (where a
    re-arm races the expiry); the re-arm probes must sit past the lazy delay
    and inside their own timeout, so every byte deterministically re-arms."""
    t = hl.TIMEOUT_MS / 1000
    arrivals = [hl.DRIP_S * i for i in range(1, 8)]
    assert min(abs(a - t) for a in arrivals) >= 0.05
    for cid in ("GET-DRIP-REARM", "MCGET-DRIP-REARM"):
        step = next(c for c in CASES if c.id == cid).step(
            hl.Planted(b"", b"", b"", key=b"hl:k"))
        assert hl.LAZY_S + 0.05 <= step.delay <= hl.REARM_TIMEOUT_MS / 2000
        assert hl.REARM_TIMEOUT_MS / 1000 >= 2 * hl.LAZY_S


def test_drip_rearm_cases_are_not_waived() -> None:
    """HARD-L3d: the deadline is armed once, so both drips are cut and their
    half-read connections closed: ordinary must-pass cases."""
    by_id = {c.id: c for c in CASES}
    for cid, fam in (("GET-DRIP-REARM", "rearm"),
                     ("MCGET-DRIP-REARM", "mcrearm")):
        c = by_id[cid]
        assert cid not in hl.KNOWN_RED and cid not in hl.CONTROL_IDS, cid
        assert c.family == fam and c.family in hl.REARM_FAMILIES, cid
        assert c.expect_close and not c.expect_reuse, cid


@pytest.mark.parametrize(("cid", "fam"), [
    ("CTRL-REARM-DRIP-INSIDE", "rearm"),
    ("CTRL-MC-REARM-DRIP-INSIDE", "mcrearm"),
])
def test_drip_inside_deadline_controls(cid: str, fam: str) -> None:
    """The accepting side of the *-DRIP-REARM boundary: the planted hit
    arrives in exactly two sends, every gap past the lazy delay, the last one
    past the 300 ms timeout of the other locations but inside the re-arm
    probes' own 900 ms deadline; nginx must serve it and pool the conn."""
    planted = hl.Planted(same=b"$5\r\nSSSSS\r\n", other=b"", probe=b"",
                         key=b"hl:k")
    c = next(c for c in CASES if c.id == cid)
    assert c.id in hl.CONTROL_IDS and c.family == fam
    assert c.needs_planted and c.expect_reuse and not c.expect_close
    step = c.step(planted)
    want = (planted.same if fam == "rearm"
            else hl._value(planted.key, planted.same))
    assert step.reply == want
    sends = [step.reply[i:i + step.chunk]
             for i in range(0, len(step.reply), step.chunk)]
    assert len(sends) == 2 and b"".join(sends) == want
    assert step.delay >= hl.LAZY_S + 0.05
    done = len(sends) * step.delay
    assert hl.TIMEOUT_MS / 1000 < done <= hl.REARM_TIMEOUT_MS / 1000 - 0.15


def test_get_wrong_key_and_control_present() -> None:
    assert "GET-WRONG-KEY" in IDS
    assert hl.CONTROL_IDS <= set(IDS)


def test_known_red_is_empty() -> None:
    """HARD-L3e bound every L2 value to its key: the wrong-key defect is
    fixed, so no case may be parked as a known defect."""
    assert hl.KNOWN_RED == {}
    assert "GET-WRONG-KEY" in IDS and "MCGET-WRONG-KEY-BODY" in IDS


def test_envelope_helpers_tolerate_non_object_keys() -> None:
    """l2_unwrap passes a value through for a key with no 64-hex suffix;
    l2_envelope refuses such a key with a clear error."""
    from test_runtime_base import l2_envelope, l2_unwrap
    odd = "hl:k"
    assert l2_unwrap(odd, b"raw-value") == b"raw-value"
    assert l2_unwrap("x" * 64, b"raw-value") == b"raw-value"
    with pytest.raises(ValueError, match="not an object key: hl:k"):
        l2_envelope(odd, b"blob")
    good = "p:" + "ab" * 32
    assert l2_unwrap(good, l2_envelope(good, b"blob")) == b"blob"


ENV_MUST_MISS = ("GET-WRONG-KEY", "GET-BARE-CTB5", "GET-ENV-DIGEST-OFF1",
                 "GET-ENV-BAD-MAGIC", "MCGET-WRONG-KEY-BODY",
                 "MCGET-BARE-CTB5")


def _fake_planted() -> hl.Planted:
    """Harvest-shaped values: CTK1 + 32-byte digest + a CTB5-looking blob."""
    def bulk(digest: bytes, blob: bytes) -> bytes:
        return hl._bulk(hl.L2ENV_MAGIC + digest + blob)
    return hl.Planted(same=bulk(b"\x11" * 32, b"CTB5-same"),
                      other=bulk(b"\x22" * 32, b"CTB5-other"),
                      probe=bulk(b"\x33" * 32, b"CTB5-probe"),
                      key=b"hl:k", other_key=b"hl:o", probe_key=b"hl:p")


def test_envelope_must_miss_cases_present_and_strict() -> None:
    by_id = {c.id: c for c in CASES}
    assert set(ENV_MUST_MISS) <= set(by_id), set(ENV_MUST_MISS) - set(by_id)
    for cid in ENV_MUST_MISS:
        c = by_id[cid]
        assert c.needs_planted and not c.expect_close and not c.expect_reuse
        assert cid not in hl.KNOWN_RED and cid not in hl.CONTROL_IDS, cid
        assert c.family == ("mcget" if cid.startswith("MCGET") else "get")


def test_envelope_must_miss_replies() -> None:
    """Each id sends exactly the value its name says (the real blob, framed
    cleanly); the digest/magic variants differ from the good value in
    exactly one place."""
    planted = _fake_planted()
    by_id = {c.id: c for c in CASES}
    good = hl._raw(planted.same)
    env, blob = good[:36], good[36:]
    assert env == hl.L2ENV_MAGIC + b"\x11" * 32 and blob == b"CTB5-same"

    assert hl._raw(by_id["GET-BARE-CTB5"].step(planted).reply) == blob
    off1 = hl._raw(by_id["GET-ENV-DIGEST-OFF1"].step(planted).reply)
    assert len(off1) == len(good) and off1[:35] == good[:35]
    assert off1[35] == good[35] ^ 1 and off1[36:] == blob
    bad = hl._raw(by_id["GET-ENV-BAD-MAGIC"].step(planted).reply)
    assert bad[:4] == b"CTK2" and bad[4:] == good[4:]
    assert by_id["GET-WRONG-KEY"].step(planted).reply == planted.other

    wrong = by_id["MCGET-WRONG-KEY-BODY"].step(planted).reply
    assert wrong == hl._value(b"hl:k", planted.other)
    assert wrong.startswith(b"VALUE hl:k 0 ")
    assert hl.L2ENV_MAGIC + b"\x22" * 32 in wrong       # the other key's body
    mc_bare = by_id["MCGET-BARE-CTB5"].step(planted).reply
    assert mc_bare == b"VALUE hl:k 0 9\r\nCTB5-same\r\nEND\r\n"


def test_strict_reply_cases_are_not_waived() -> None:
    """HARD-L3a/b fixed the lock "+OK" and walk-cursor checks: none of their
    cases may be parked in KNOWN_RED."""
    strict = {f"{fam}-{w}" for fam in ("SCAN", "SSCAN")
              for w in ("CURSOR-NONDIGIT", "CURSOR-EMPTY", "CURSOR-OVER-U64",
                        "CURSOR-U64-MAX")}
    strict |= {"LOCK-PLUS-QUEUED", "LOCK-PLUS-OKX", "LOCK-ACQUIRED-OK"}
    assert strict <= set(IDS), strict - set(IDS)
    assert not strict & set(hl.KNOWN_RED), strict & set(hl.KNOWN_RED)


MC_STRICT = ("MCGET-FLAGS-OVER-U32", "MCGET-FLAGS-HUGE",
             "MCGET-FLAGS-NONDIGIT", "MCGET-VALUE-KEY-MISMATCH",
             "MCGET-HIT-THEN-TRAIL")


def test_strict_mc_value_cases_are_not_waived() -> None:
    """HARD-L3c: mc_parse refuses a VALUE line with a bad flags word or
    another key, and a hit with bytes behind it.  None of those cases may be
    parked in KNOWN_RED, and each refusal closes the connection."""
    by_id = {c.id: c for c in CASES}
    assert set(MC_STRICT) <= set(IDS), set(MC_STRICT) - set(IDS)
    assert not set(MC_STRICT) & set(hl.KNOWN_RED)
    for cid in MC_STRICT:
        c = by_id[cid]
        assert c.expect_close and not c.expect_reuse, cid
        assert c.needs_planted and cid not in hl.CONTROL_IDS, cid


def test_mc_flags_u32_boundary_pair() -> None:
    """u32 max is the accepted side (a planted-body control: P1 must fire),
    u32 max + 1 the refused side; otherwise both replies are identical."""
    planted = hl.Planted(same=b"$1\r\nS\r\n", other=b"$1\r\nO\r\n",
                         probe=b"$1\r\nP\r\n", key=b"hl:k",
                         other_key=b"hl:o")
    by_id = {c.id: c for c in CASES}
    ok = by_id["CTRL-MC-FLAGS-U32-MAX"]
    over = by_id["MCGET-FLAGS-OVER-U32"]
    assert ok.id in hl.CONTROL_IDS and ok.family == "mcctrl"
    assert not ok.expect_close and ok.needs_planted
    assert ok.step(planted).reply == b"VALUE hl:k 4294967295 1\r\nS\r\nEND\r\n"
    assert over.step(planted).reply == (
        b"VALUE hl:k 4294967296 1\r\nS\r\nEND\r\n")
    assert by_id["MCGET-VALUE-KEY-MISMATCH"].step(planted).reply.startswith(
        b"VALUE hl:o 0 1\r\n")
    assert by_id["MCGET-HIT-THEN-TRAIL"].step(planted).reply == (
        b"VALUE hl:k 0 1\r\nS\r\nEND\r\nEND\r\n")


def test_known_red_rows_name_real_cases_and_props() -> None:
    for cid, props in hl.KNOWN_RED.items():
        assert cid in IDS, cid
        assert props and props <= set(hl.PROPS), (cid, props)
        assert cid not in hl.CONTROL_IDS


def test_planted_cases_get_their_bodies() -> None:
    planted = hl.Planted(same=b"$1\r\nS\r\n", other=b"$1\r\nO\r\n",
                         probe=b"$1\r\nP\r\n")
    for c in CASES:
        step = c.step(planted)
        assert isinstance(step, hl.hp.Step)
        if "TRAIL" in c.id and c.id not in ("GET-TRAIL-BULK-FIRST",
                                            "MCGET-HIT-THEN-TRAIL"):
            # memcached carries the blob itself, Redis the bulk reply.
            want = (hl._raw(planted.probe) if c.family in hl.MC_FAMILIES
                    else planted.probe)
            assert want in step.reply + step.late, c.id
    assert hl.Planted(b"", b"", b"").same == b""


KNOWN = {"K": frozenset({"P1-origin", "P2-no-l1"})}


@pytest.mark.parametrize(("cid", "failed", "verdict"), [
    ("X", set(), "green"),
    ("X", {"P4-closed"}, "red"),
    ("K", {"P1-origin"}, "known-red"),
    ("K", {"P1-origin", "P2-no-l1"}, "known-red"),
    ("K", set(), "xpass"),                                  # fixed: flip it
    ("K", {"P1-origin", "P5-latency"}, "known-red-drift"),  # new failure
    ("CTRL-PLANTED-FRESH", set(), "control-broken"),        # oracle blind
    ("CTRL-PLANTED-FRESH", {"P2-no-l1"}, "control-broken"),
    ("X", {"H-fired"}, "harness-fail"),
    ("K", {"H-fired", "P1-origin"}, "harness-fail"),        # never waivable
])
def test_classify(cid: str, failed: set[str], verdict: str) -> None:
    assert hl.classify(cid, failed, KNOWN) == verdict


@pytest.mark.parametrize(("failed", "served", "verdict"), [
    ({"P1-origin", "P2-no-l1"}, True, "control-ok"),
    ({"P1-origin"}, True, "control-ok"),
    # Negative controls for the old oracle (P1 in failed => control-ok): a
    # quick 500 trips P1 without the planted body being served.
    ({"P1-origin"}, False, "control-broken"),
    ({"P1-origin"}, None, "control-broken"),
    # The planted body was served but an unrelated property failed too.
    ({"P1-origin", "P6-errlog"}, True, "control-broken"),
    ({"P1-origin", "P3-sanitizer"}, True, "control-broken"),
])
def test_control_needs_planted_body_served(failed: set[str], served: bool | None,
                                           verdict: str) -> None:
    for cid in hl.CONTROL_IDS:
        assert hl.classify(cid, failed, KNOWN, planted_served=served) == verdict


def test_control_served_requires_exact_body_status_and_hit() -> None:
    assert hl.control_served(200, "b", "b", 1)
    assert not hl.control_served(500, "b", "b", 1)        # quick 500
    assert not hl.control_served(200, "origin", "b", 1)   # another body
    assert not hl.control_served(200, "b", "b", 0)        # no L2 hit counted
    assert not hl.control_served(200, "b", None, 1)       # nothing harvested


def test_unfired_known_red_case_is_not_waived() -> None:
    """Old oracle recorded a missing command as P4-closed, which the
    DRIP-REARM known-red row allows: the case went known-red without ever
    running its fault.  The new H-fired property is not waivable."""
    for cid in ("GET-DRIP-REARM", "MCGET-DRIP-REARM"):
        old = {cid: frozenset({"P4-closed", "P5-latency"})}  # pre-HARD-L3d row
        assert hl.classify(cid, {"P4-closed"}, old) == "known-red"
        assert hl.classify(cid, {"H-fired"}, old) == "harness-fail"
        assert hl.classify(cid, {"H-fired", "P4-closed"}, old) == "harness-fail"
        assert hl.classify(cid, {"P4-closed"}) == "red"   # row removed
    assert "harness-fail" not in hl.ACCEPTED
    assert hl.HARNESS_PROP not in hl.PROPS


def test_lock_reply_verdict_cases() -> None:
    """HARD-L-READLOCK-BULK: SET NX PX answers "+OK" or the nil "$-1"; only
    the nil is "a peer holds the lock".  A non-nil bulk (and an integer or an
    array) is outside that grammar: not held, and not poolable."""
    lock = {c.id: c for c in CASES if c.family == "lock"}
    held = [cid for cid, c in lock.items() if c.lock_held]
    assert held == ["LOCK-HELD-NIL"]
    planted = hl.Planted(b"", b"", b"", key=b"hl:k")
    assert lock["LOCK-HELD-NIL"].step(planted).reply == b"$-1\r\n"
    assert lock["LOCK-ACQUIRED-OK"].step(planted).reply == b"+OK\r\n"
    for cid, reply in (("LOCK-TYPE-BULK", b"$2\r\nOK\r\n"),
                       ("LOCK-TYPE-BULK-EMPTY", b"$0\r\n\r\n")):
        assert lock[cid].step(planted).reply == reply
        assert lock[cid].expect_close, cid
    for cid in ("LOCK-TYPE-INT", "LOCK-TYPE-NULLARR", "LOCK-LEN-NEG2",
                "LOCK-LEN-NONDIGIT", "LOCK-LEN-OVER-INT64"):
        assert lock[cid].expect_close and not lock[cid].lock_held, cid
    # A framed -ERR stays poolable; SET/DEL wrong types keep the drain rule.
    assert not lock["LOCK-TYPE-ERR"].expect_close
    for fam in ("SET", "DEL"):
        assert not next(c for c in CASES
                        if c.id == f"{fam}-TYPE-NULLARR").expect_close
    assert not any(c.lock_held for c in CASES if c.family != "lock")
    assert "P7-lock" in hl.PROPS


@pytest.mark.parametrize(("cid", "delta", "bad"), [
    ("LOCK-HELD-NIL", 1, False),        # nil honoured: parked for the fill
    ("LOCK-HELD-NIL", 0, True),         # fail-open: went to the origin
    ("LOCK-HELD-NIL", 2, True),         # one request counted twice
    ("LOCK-TYPE-BULK", 0, False),       # foreign reply: per-box regen
    ("LOCK-TYPE-BULK", 1, True),        # read as held (the old behaviour)
    ("LOCK-LEN-NEG2", 1, True),
    ("LOCK-ACQUIRED-OK", 0, False),
    ("LOCK-ACQUIRED-OK", 2, True),
    ("LOCK-PLUS-QUEUED", 0, False),     # not "+OK": per-box regen
    ("LOCK-PLUS-OKX", 1, True),         # must never park as held
    ("SET-TYPE-NIL", 3, False),         # not a lock case: no verdict
])
def test_lock_verdict_problem(cid: str, delta: int, bad: bool) -> None:
    c = next(c for c in CASES if c.id == cid)
    assert (hl.lock_verdict_problem(c, delta) is not None) == bad


def test_mcget_crlf_split_must_be_accepted() -> None:
    c = next(c for c in CASES if c.id == "MCGET-CRLF-SPLIT")
    assert c.expect_reuse and not c.expect_close
    # The only other accepted-reply cases: the largest legal walk cursor,
    # which the walk must carry to its next page on the same connection, and
    # the drip-inside-the-deadline hits, pooled for the probe's lookup.
    assert {x.id for x in CASES if x.expect_reuse} == {
        c.id, "SCAN-CURSOR-U64-MAX", "SSCAN-CURSOR-U64-MAX",
        "CTRL-REARM-DRIP-INSIDE", "CTRL-MC-REARM-DRIP-INSIDE"}


# CT-REDIS-PREAMBLE-TRAILING-BYTES: bytes trailing the last preamble reply,
# sent in the same write (AUTH pre-answers SELECT), are `protocol` too.
PREAMBLE_PLANTED = hl.Planted(b"$1\r\nx\r\n", b"", b"$1\r\ny\r\n",
                              key=b"hl:k")
PREAMBLE_TRAILING = {"AUTH-OK-UNSOLICITED": b"+OK\r\n+OK\r\n:1\r\n",
                     "SELECT-OK-UNSOLICITED": b"+OK\r\n:1\r\n",
                     "AUTH-EARLY-HIT": b"+OK\r\n+OK\r\n$1\r\nx\r\n",
                     "SELECT-TRAIL": b"+OK\r\n$1\r\ny\r\n"}


PREAMBLE_COMMON = {f"{f}-{t}" for f in ("AUTH", "SELECT") for t in (
    "LEN-NEG2", "LEN-NONDIGIT", "LEN-EMPTY", "LEN-OVER-INT64", "LEN-HUGE",
    "TYPE-NULLARR", "TYPE-RESP3-NULL", "TYPE-PUSH", "TYPE-MAP")}


def test_preamble_framing_cases_assert_protocol() -> None:
    """CT-REDIS-PREAMBLE-OK-BARE-LF: a bare-LF or stray-CR success line and
    a wrong reply type in the AUTH/SELECT preamble are `protocol`."""
    want = {"OK-BARE-LF": b"+OK\n", "OK-STRAY-CR": b"+O\rK\r\n",
            "TYPE-INT": b":1\r\n"}
    for fam in ("AUTH", "SELECT"):
        for tail, reply in want.items():
            c = next(c for c in CASES if c.id == f"{fam}-{tail}")
            assert c.family == fam.lower() and c.expect_close, c.id
            assert c.reason == "protocol", c.id
            assert c.step(PREAMBLE_PLANTED).reply == reply, c.id
    reasoned = {c.id for c in CASES
                if c.reason and c.family in hl.PREAMBLE_FAMILIES}
    assert reasoned == ({f"{f}-{t}" for f in ("AUTH", "SELECT") for t in want}
                        | set(PREAMBLE_TRAILING) | set(PREAMBLE_COMMON)
                        | set(PREAMBLE_STRAY_CR_NO_LF)
                        | set(PREAMBLE_TYPE_NO_LF)
                        | {f"{f}-TYPE-ERR" for f in ("AUTH", "SELECT")}
                        | {"AUTH-TRAIL"})
    # CT-HL2-PREAMBLE-REASON-SWEEP: a refused non-"+" reply line is
    # `protocol`; a framed -ERR is the one `auth_tls` refusal.
    for f in ("AUTH", "SELECT"):
        assert next(c for c in CASES if c.id == f"{f}-TYPE-ERR"
                    ).reason == "auth_tls"
    for cid in PREAMBLE_COMMON | {"AUTH-TRAIL"}:
        assert next(c for c in CASES if c.id == cid).reason == "protocol", cid
    assert "P8-reason" in hl.PROPS


@pytest.mark.parametrize("cid", sorted(PREAMBLE_TRAILING))
def test_preamble_trailing_cases_assert_protocol(cid: str) -> None:
    c = next(c for c in CASES if c.id == cid)
    assert c.family in hl.PREAMBLE_FAMILIES
    assert c.expect_close
    assert c.reason == "protocol"
    step = c.step(PREAMBLE_PLANTED)
    assert step.reply == PREAMBLE_TRAILING[cid]
    # One write: the junk rides with the last preamble reply.
    assert (step.chunk, step.delay, step.late) == (0, 0.0, b"")
    assert (step.then, step.never) == (hl.hp.NONE, False)


# CT-REDIS-PREAMBLE-STRAY-CR: a SELECT reply line holding a CR not followed
# by LF, no LF after it, and the peer holding the connection open: refused as
# `protocol` at once, never waited on until the read timeout.
PREAMBLE_STRAY_CR_NO_LF = {"SELECT-STRAY-CR-NO-LF": b"+OK\rX",
                           "SELECT-ERR-STRAY-CR-NO-LF": b"-ERR bad\rX"}


@pytest.mark.parametrize("cid", sorted(PREAMBLE_STRAY_CR_NO_LF))
def test_preamble_stray_cr_no_lf_cases_assert_protocol(cid: str) -> None:
    c = next(c for c in CASES if c.id == cid)
    assert c.family == "select"
    assert c.expect_close and not c.expect_reuse and not c.needs_planted
    assert c.reason == "protocol"
    step = c.step(PREAMBLE_PLANTED)
    assert step.reply == PREAMBLE_STRAY_CR_NO_LF[cid]
    # No LF anywhere in the reply, the CR is not its last byte, and the peer
    # holds the connection open after one write: only the stray CR itself
    # can end the op before the read timeout.
    assert b"\n" not in step.reply
    assert b"\r" in step.reply[:-1] and not step.reply.endswith(b"\r")
    assert (step.chunk, step.delay, step.late) == (0, 0.0, b"")
    assert (step.then, step.never) == (hl.hp.NONE, False)


# CT-REDIS-PREAMBLE-TYPE-WAIT: a SELECT reply line whose first byte is
# neither "+" nor "-", no LF after it, and the peer holding the connection
# open: refused as `protocol` on that byte, never waited on until the read
# timeout.
PREAMBLE_TYPE_NO_LF = {"SELECT-INT-NO-LF": b":1",
                       "SELECT-BULK-NO-LF": b"$3"}


@pytest.mark.parametrize("cid", sorted(PREAMBLE_TYPE_NO_LF))
def test_preamble_type_no_lf_cases_assert_protocol(cid: str) -> None:
    c = next(c for c in CASES if c.id == cid)
    assert c.family == "select"
    assert c.expect_close and not c.expect_reuse and not c.needs_planted
    assert c.reason == "protocol"
    step = c.step(PREAMBLE_PLANTED)
    assert step.reply == PREAMBLE_TYPE_NO_LF[cid]
    # The wrong type shows in the first byte; no CR or LF follows it, and
    # the peer holds the connection open after one write: only the type
    # byte itself can end the op before the read timeout.
    assert step.reply[:1] not in (b"+", b"-")
    assert b"\n" not in step.reply and b"\r" not in step.reply
    assert (step.chunk, step.delay, step.late) == (0, 0.0, b"")
    assert (step.then, step.never) == (hl.hp.NONE, False)


@pytest.mark.parametrize("fam", ["AUTH", "SELECT"])
def test_preamble_crlf_split_stays_accepted(fam: str) -> None:
    """The split `+OK\r` then `\n` reply is the negative control of the
    stray-CR refusal: a CR as the last received byte still waits."""
    c = next(c for c in CASES if c.id == f"{fam}-CRLF-SPLIT")
    step = c.step(PREAMBLE_PLANTED)
    assert step.reply == b"+OK\r\n" and step.chunk == len(b"+OK\r")
    assert step.delay > 0 and step.then == hl.hp.NONE
    assert not c.expect_close and c.reason == ""


LINE_END = {"PLUS-LF-INSIDE": b"+O\nK\r\n", "PLUS-LF-END": b"+OK\n",
            "PLUS-STRAY-CR": b"+O\rK\r\n"}


def test_lock_drain_line_end_cases_assert_protocol() -> None:
    """CT-REDIS-LOCK-DRAIN-FRAMING: a bare LF or a stray CR in the reply
    line read by the SET drain or the lock reader is `protocol` (never a
    timeout), and the connection is closed."""
    planted = hl.Planted(b"", b"", b"", key=b"hl:k")
    for fam in ("SET", "LOCK"):
        for tail, reply in LINE_END.items():
            c = next(c for c in CASES if c.id == f"{fam}-{tail}")
            assert c.family == fam.lower() and c.expect_close, c.id
            assert c.reason == "protocol" and not c.lock_held, c.id
            assert not c.expect_reuse, c.id
            assert c.step(planted).reply == reply, c.id
    reasoned = {c.id for c in CASES
                if c.reason and c.family not in hl.PREAMBLE_FAMILIES}
    assert reasoned == ({f"{f}-{t}" for f in ("SET", "LOCK") for t in LINE_END}
                        | set(GET_LINE_END)
                        | {"SET-LEN-OVER-MAX", "LOCK-LEN-OVER-MAX"})


GET_LINE_END = {"GET-LEN-STRAY-CR": b"$5\rX\r\n", "GET-LEN-LF-END": b"$5\n"}


def test_get_line_end_cases_assert_protocol() -> None:
    """CT-REDIS-GET-SCAN-STRAY-CR: a stray CR, or a bare LF with no later
    CRLF, in the GET reply's length line is `protocol` at once (never a
    timeout), and the connection is closed."""
    planted = hl.Planted(b"", b"", b"", key=b"hl:k")
    for cid, reply in GET_LINE_END.items():
        c = next(c for c in CASES if c.id == cid)
        assert c.family == "get" and c.expect_close, cid
        assert c.reason == "protocol" and not c.expect_reuse, cid
        assert not c.needs_planted, cid
        assert c.step(planted).reply == reply, cid


def test_reason_problem() -> None:
    c = next(c for c in CASES if c.id == "AUTH-OK-BARE-LF")
    select = _cmd(b"SELECT", b"2")
    get = _cmd(b"GET", b"hl:k")
    assert hl.reason_problem(c, 1, []) is None
    assert hl.reason_problem(c, 1, [select]) is None     # same pipeline
    assert "delta 0" in hl.reason_problem(c, 0, [select])  # not counted
    assert "delta 2" in hl.reason_problem(c, 2, [])
    assert "went on to" in hl.reason_problem(c, 1, [select, get])
    assert "went on to" in hl.reason_problem(c, 0, [get])
    assert "went on to" in hl.reason_problem(c, 1, [_cmd()])
    plain = next(c for c in CASES if c.id == "AUTH-CRLF-SPLIT")
    assert hl.reason_problem(plain, 0, [select, get]) is None
    # Outside the preamble only the count is judged: a later command on
    # the connection is P4's business, not a preamble bypass.
    lock = next(c for c in CASES if c.id == "LOCK-PLUS-STRAY-CR")
    assert hl.reason_problem(lock, 1, [get]) is None
    assert "delta 0" in hl.reason_problem(lock, 0, [])
    assert "delta 2" in hl.reason_problem(lock, 2, [])


def test_admin_cases_assert_the_read_deadline() -> None:
    """CT-HL2-ADMIN-REASON-OBSERVABLE: admin ops have no vhost reason slot,
    so every admin case states whether the read deadline must cut it, and
    exactly DRIP and NEVER must; no other case asserts it.  LEN-OVER-MAX
    left the set with CT-REDIS-LEN-OVER-MAX-WAIT."""
    for c in CASES:
        if c.family not in hl.ADMIN_FAMILIES:
            assert c.read_timeout is None, c.id
            continue
        tail = c.id.split("-", 1)[1]
        assert c.read_timeout is (tail in hl.ADMIN_DEADLINE_CASES), c.id
        assert not c.reason, c.id      # no counter slot to assert it on
    assert hl.ADMIN_DEADLINE_CASES == {"DRIP", "NEVER"}
    for fam in ("DEL", "SCAN", "SSCAN"):
        for tail in hl.ADMIN_DEADLINE_CASES:
            assert f"{fam}-{tail}" in IDS


SCAN_LINE_END = {"LEN-STRAY-CR": b"*2\r\n$1\rX\r\n", "LEN-LF-END": b"*2\r\n$1\n"}


def test_scan_line_end_cases_refuse_before_the_deadline() -> None:
    """CT-REDIS-GET-SCAN-STRAY-CR for the walk: a stray CR, or a bare LF
    with no later CRLF, in the cursor's length line fails the purge at
    once (read_timeout False) and closes the connection."""
    planted = hl.Planted(b"", b"", b"", key=b"hl:k")
    for fam in ("SCAN", "SSCAN"):
        for tail, reply in SCAN_LINE_END.items():
            c = next(c for c in CASES if c.id == f"{fam}-{tail}")
            assert c.family == fam.lower() and c.expect_close, c.id
            assert c.admin == "fail" and c.read_timeout is False, c.id
            assert not c.expect_reuse and not c.needs_planted, c.id
            assert c.step(planted).reply == reply, c.id


_BY_ID = {c.id: c for c in CASES}
_OVER = b"$%d\r\n" % (hl.MAX_SIZE + 4096)
_NO_BODY = hl.Planted(b"", b"", b"", key=b"hl:k")


@pytest.mark.parametrize("fam", ["SET", "LOCK", "DEL", "SCAN", "SSCAN"])
def test_len_over_max_cases_refuse_at_once(fam: str) -> None:
    """CT-REDIS-LEN-OVER-MAX-WAIT: a bulk length the reader's buffer can
    never hold is refused at once: `protocol` for SET and LOCK, no read
    deadline for the admin families."""
    c = _BY_ID[f"{fam}-LEN-OVER-MAX"]
    assert c.expect_close and not c.expect_reuse, c.id
    if fam in ("SET", "LOCK"):
        assert c.reason == "protocol" and c.read_timeout is None, c.id
    else:
        assert not c.reason and c.read_timeout is False, c.id
    head = b"*2\r\n" if fam in ("SCAN", "SSCAN") else b""
    assert c.step(_NO_BODY).reply == head + _OVER, c.id


@pytest.mark.parametrize("fam", ["SCAN", "SSCAN"])
def test_scan_caps_are_probed_one_past_the_edge(fam: str) -> None:
    """CT-REDIS-LEN-OVER-MAX-WAIT: the SCAN/SSCAN cursor and page caps are
    probed one byte past their edge and refused without the deadline."""
    c = _BY_ID[f"{fam}-CURSOR-LEN-21"]
    assert c.admin == "fail" and c.read_timeout is False, c.id
    assert c.step(_NO_BODY).reply == b"*2\r\n$21\r\n", c.id
    c = _BY_ID[f"{fam}-KEY-LEN-OVER-PAGE"]
    assert c.admin == "fail" and c.read_timeout is False, c.id
    reply = c.step(_NO_BODY).reply
    head = b"*2\r\n$1\r\n0\r\n*1\r\n$"
    assert reply.startswith(head) and reply.endswith(b"\r\n"), c.id
    n = int(reply[len(head):-2])
    # the key payload and its CRLF end one byte past the page cap
    assert len(reply) + n + 2 == hl.ITER_REPLY_MAX + 1, c.id


_INFO = "2026/12/09 00:00:00 [info] 7#7: *3 "


@pytest.mark.parametrize("cid,lines,want", [
    ("SCAN-LEN-NEG2", [], None),
    ("SCAN-LEN-NEG2", [_INFO + "cache_turbo: L2 all-purge abandoned"], None),
    ("SCAN-LEN-NEG2", [_INFO + "cache_turbo: redis SCAN timed out "
                       "(110: Connection timed out)"], "waited out"),
    ("SSCAN-LEN-LF-END", [_INFO + "cache_turbo: redis SSCAN read timer "
                          "fired on a SUSPENDED walk"], "waited out"),
    ("DEL-TYPE-SIMPLE", [_INFO + "cache_turbo: redis read timed out"],
     "waited out"),
    ("DEL-NEVER", [], "never cut"),
    ("DEL-NEVER", [_INFO + "cache_turbo: redis command error"], "never cut"),
    ("DEL-NEVER", [_INFO + "cache_turbo: redis read timed out"], None),
    ("SCAN-LEN-OVER-MAX", [_INFO + "cache_turbo: redis SCAN timed out"],
     "waited out"),
    ("SCAN-LEN-OVER-MAX", [], None),
    ("DEL-LEN-OVER-MAX", [_INFO + "cache_turbo: redis read timed out"],
     "waited out"),
    # Write and TLS handshake deadlines are not read deadlines: no match.
    ("DEL-NEVER", [_INFO + "cache_turbo: redis write timed out "
                   "(110: Connection timed out)"], "never cut"),
    ("DEL-NEVER", [_INFO + "cache_turbo: redis TLS handshake timed out"],
     "never cut"),
    ("SCAN-LEN-NEG2", [_INFO + "cache_turbo: redis write timed out"], None),
    ("SCAN-LEN-NEG2", [_INFO + "cache_turbo: redis TLS handshake timed out"],
     None),
    ("DEL-NEVER", [_INFO + "cache_turbo: redis AUTH/SELECT timed out"], None),
    ("DEL-NEVER", [_INFO + "cache_turbo: redis lock timed out"], None),
    # Not an admin case: nothing asserted either way.
    ("GET-NEVER", [], None),
    ("GET-NEVER", [_INFO + "cache_turbo: redis GET timed out"], None),
])
def test_deadline_problem(cid: str, lines: list[str], want: str | None) -> None:
    got = hl.deadline_problem(next(c for c in CASES if c.id == cid), lines)
    assert (got is None) if want is None else (want in got), got


def test_timeout_log_matches_every_redis_timeout_line() -> None:
    """TIMEOUT_LOG is tied to the source: every redis.c log call carrying
    NGX_ETIMEDOUT matches it, and no other redis.c log text does."""
    src = (Path(__file__).resolve().parents[2] / "src"
           / "ngx_http_cache_turbo_redis.c").read_text()
    calls = re.findall(r"ngx_log_error\(\s*NGX_LOG_\w+,\s*[\w>\-]+,\s*"
                       r"(\w+),\s*((?:\"(?:[^\"\\]|\\.)*\"\s*)+)", src)
    assert calls
    timed = [(err, "".join(re.findall(r"\"((?:[^\"\\]|\\.)*)\"", lit)))
             for err, lit in calls]
    hits = [t for err, t in timed if err == "NGX_ETIMEDOUT"]
    assert len(hits) >= 5           # read, write, AUTH/SELECT, SCAN, SSCAN
    # The write and TLS handshake deadlines are not read deadlines.
    not_read = [t for t in hits if "write timed out" in t or "TLS" in t]
    assert len(not_read) >= 2       # redis_write + both TLS handshake sites
    for text in hits:
        if text in not_read:
            assert not hl.TIMEOUT_LOG.search(text), text
        else:
            assert hl.TIMEOUT_LOG.search(text), text
    for err, text in timed:
        if err != "NGX_ETIMEDOUT":
            assert not hl.TIMEOUT_LOG.search(text), text


def test_fire_publishes_command_and_time_together() -> None:
    """The armed record carries command and timestamp as one value; there is
    no separate field a reader could see unset."""
    names = {f.name for f in hl.dataclasses.fields(hl._Armed)}
    assert "fire" in names and not names & {"fired", "fired_at"}
    rig: Any = object.__new__(hl._Rig)
    rig.lock = threading.Lock()
    cmd = _cmd(b"GET", hl._wire("k"))
    rig.armed = hl._Armed("get", "k", hl.hp.Step(reply=b"$-1\r\n"))
    t0 = time.monotonic()
    step = rig._respond(cmd, lambda _c: hl.hp.Step(reply=b"benign"))
    assert step.reply == b"$-1\r\n"
    fire = rig.armed.fire
    assert fire is not None and fire.cmd is cmd and fire.at >= t0 > 0
    # A second matching command is benign: the fault fires once.
    again = rig._respond(cmd, lambda _c: hl.hp.Step(reply=b"benign"))
    assert again.reply == b"benign" and rig.armed.fire is fire


def test_safe_fetch_records_dropped_connection(monkeypatch) -> None:
    def boom(*_a, **_k):
        raise http.client.RemoteDisconnected("closed without response")

    monkeypatch.setattr(hl, "fetch", boom)
    st, body, hdrs = hl.safe_fetch(1, "/x")
    assert st == 0 and "RemoteDisconnected" in body and hdrs == {}
    monkeypatch.setattr(hl, "fetch", lambda *_a, **_k: (200, "ok", {}))
    assert hl.safe_fetch(1, "/x") == (200, "ok", {})   # healthy path untouched
    # Negative control: the bare fetch the old runner used propagates.
    monkeypatch.setattr(hl, "fetch", boom)
    with pytest.raises(http.client.RemoteDisconnected):
        hl.fetch(1, "/x")


def test_worker_loss_and_descendants() -> None:
    assert hl.worker_loss(frozenset({1, 2}), frozenset({1, 2})) == frozenset()
    assert hl.worker_loss(frozenset({1, 2}), frozenset({1, 3})) == {2}  # replaced
    assert hl.worker_loss(frozenset({1}), frozenset({1, 9})) == frozenset()
    child = subprocess.Popen(["sleep", "30"])
    try:
        before = hl.descendants(os.getpid())
        assert child.pid in before
        # The old oracle looked at the master only: it stays alive here while
        # the child is gone; worker_loss sees the exit.
        child.kill()
        child.wait()
        after = hl.descendants(os.getpid())
        assert hl.worker_loss(before, after) >= {child.pid}
    finally:
        child.kill()
        child.wait()
    assert hl.descendants(2 ** 22 + 12345) == frozenset()   # no such pid


def _look(conn: int, key: bytes, verb: bytes = b"GET") -> hl.hp.Command:
    return hl.hp.Command(conn=conn, args=(verb, key))


def test_probe_wire_record_required() -> None:
    pw = hl._wire("p")
    other = [_look(0, hl._wire("zz"))]
    # Old oracle: a probe answered by the origin without any L2 lookup passed.
    assert "no wire record" in (hl.probe_wire_problem(other, pw, 0, True) or "")
    assert "no wire record" in (hl.probe_wire_problem([], pw, None, False) or "")
    # Closed faulted conn: the lookup must ride another connection.
    assert "faulted conn 0" in (hl.probe_wire_problem([_look(0, pw)], pw, 0, True) or "")
    assert hl.probe_wire_problem([_look(1, pw)], pw, 0, True) is None
    # Clean framing: reuse is fine, the lookup just has to exist.
    assert hl.probe_wire_problem([_look(0, pw)], pw, 0, False) is None
    assert hl.probe_wire_problem([_look(0, pw, b"get")], pw, 0, False) is None


def test_validate_only_rejects_unknown_ids() -> None:
    hl.validate_only(None, IDS)
    hl.validate_only({IDS[0], IDS[1]}, IDS)             # valid subset works
    with pytest.raises(ValueError, match="TYPO"):
        hl.validate_only({"TYPO"}, IDS)                 # typo only
    with pytest.raises(ValueError, match="NOPE"):
        hl.validate_only({IDS[0], "NOPE"}, IDS)         # one valid, one typo


def test_run_matrix_rejects_unknown_id_before_starting_anything() -> None:
    with pytest.raises(ValueError, match="BOGUS"):
        hl.run_matrix(None, {"BOGUS"})                  # type: ignore[arg-type]


class _Res:
    process = None

    def __init__(self, log: list[str], fail: str | None = None) -> None:
        self.log, self.fail = log, fail

    def start(self) -> None:
        self.log.append("start")
        if self.fail:
            raise OSError(self.fail)

    def stop(self) -> None:
        self.log.append("stop")

    def write_config(self) -> None:
        pass

    config_test = write_config


def test_partial_startup_failure_releases_started_resources() -> None:
    log: list[str] = []
    rig: Any = object.__new__(hl._Rig)
    rig.redis = _Res(log)
    rig.mc = _Res(log, fail="address in use")
    rig.harvest = _Res(log)
    rig.origin = _Res(log)
    rig.node = _Res(log)
    with pytest.raises(OSError, match="address in use"):
        rig.start()
    # redis started, mc failed -> every listener stopped, harvest never started.
    assert log.count("stop") == 5 and log.count("start") == 2


def test_cleanup_failure_does_not_mask_the_original_error() -> None:
    class _BadStop(_Res):
        def stop(self) -> None:
            raise RuntimeError("stop failed")

    log: list[str] = []
    rig: Any = object.__new__(hl._Rig)
    rig.redis = _Res(log, fail="original")
    rig.mc = rig.harvest = rig.origin = _Res(log)
    rig.node = _BadStop(log)
    with pytest.raises(OSError, match="original"):
        rig.start()


def _cmd(*args: bytes) -> hl.hp.Command:
    return hl.hp.Command(conn=0, args=args)


def _case(fam: str, own: bool = False) -> hl.Case:
    return hl.Case("X", fam, hl._s(b"+OK\r\n"), own_flow_ok=own)


def test_own_flow_preamble_takes_every_later_command() -> None:
    for fam in ("auth", "select"):
        c = _case(fam)
        assert hl._own_flow(c, "k", _cmd(b"GET", b"hl:variant-index"))
        assert hl._own_flow(c, "k", _cmd(b"SELECT", b"2"))


def test_own_flow_walk_page_vs_reuse() -> None:
    tag = (hl.PREFIX + "tag:k").encode()
    assert hl._own_flow(_case("scan"), "k", _cmd(b"SCAN", b"x"))
    assert not hl._own_flow(_case("scan"), "k", _cmd(b"GET", hl._wire("o")))
    assert hl._own_flow(_case("sscan"), "k", _cmd(b"SSCAN", tag, b"x"))
    assert not hl._own_flow(_case("sscan"), "k",
                            _cmd(b"SSCAN", b"hl:tag:other", b"0"))
    assert not hl._own_flow(_case("sscan"), "k", _cmd(b"SCAN", b"0"))


def test_own_flow_other_families() -> None:
    assert not hl._own_flow(_case("get"), "k", _cmd(b"SET", hl._wire("k")))
    late = _case("get", own=True)
    assert hl._own_flow(late, "k", _cmd(b"SET", hl._wire("k")))
    assert not hl._own_flow(late, "k", _cmd(b"GET", hl._wire("other")))
    assert hl._own_flow(_case("get"), "k", _cmd(b"PING"))   # no key arg


def test_only_green_known_red_and_control_ok_accepted() -> None:
    assert hl.ACCEPTED == {"green", "known-red", "control-ok"}


def test_summary_counts_verdicts() -> None:
    rs = [hl.Result("a", verdict="green"), hl.Result("b", verdict="green"),
          hl.Result("c", verdict="known-red")]
    assert hl.summarize(rs) == {"total": 3, "green": 2, "known-red": 1}


_ITER_REPLY_DEFINE = re.compile(
    r"^#define[ \t]+NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY[ \t]+\(([^()\n]*)\)[ \t]*$",
    re.MULTILINE)
_INT_PRODUCT = re.compile(r"^\s*\d+(\s*\*\s*\d+)*\s*$")


def test_iter_reply_max_matches_c_define() -> None:
    """hostile_l2.ITER_REPLY_MAX must equal the C cap it mirrors, so a lowered
    NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY cannot silently weaken the
    KEY-LEN-OVER-PAGE case."""
    src = (Path(__file__).resolve().parents[2] / "src"
           / "ngx_http_cache_turbo_redis.c")
    text = src.read_text(encoding="utf-8")
    found = _ITER_REPLY_DEFINE.findall(text)
    assert len(found) == 1, (
        "expected exactly one '#define NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY "
        f"(<integer product>)' in {src.name}, found {len(found)}")
    body = found[0]
    assert _INT_PRODUCT.match(body), (
        f"unsupported define shape in {src.name}: {body!r} "
        "(only integer literals joined by '*' are accepted)")
    value = 1
    for factor in body.split("*"):
        value *= int(factor)
    assert value == hl.ITER_REPLY_MAX, (
        f"hostile_l2.ITER_REPLY_MAX={hl.ITER_REPLY_MAX} drifted from "
        f"{src.name} NGX_HTTP_CACHE_TURBO_REDIS_MAX_ITER_REPLY={value}")


def test_later_commands_skips_only_the_pipelined_lock_del() -> None:
    case = hl.Case("X", "del", hl._s(b"+OK\r\n"))
    lock = (hl.PREFIX + "lock:" + hl._sha("k")).encode()
    unlock = _cmd(b"DEL", lock)
    other = _cmd(b"DEL", (hl.PREFIX + "lock:" + hl._sha("p")).encode())
    probe = _cmd(b"GET", hl._wire("p"))
    assert hl._later_commands(case, "k", [unlock]) == []
    assert hl._later_commands(case, "k", [unlock, probe]) == [probe]
    assert hl._later_commands(case, "k", [unlock, unlock]) == [unlock]
    assert hl._later_commands(case, "k", [probe, unlock]) == [probe, unlock]
    assert hl._later_commands(case, "k", [other]) == [other]
    get = hl.Case("X", "get", hl._s(b"+OK\r\n"))
    assert hl._later_commands(get, "k", [unlock]) == [unlock]


def test_del_cases_expect_a_failed_purge_unless_the_reply_is_valid() -> None:
    admin = {c.id: c.admin for c in hl.build_cases() if c.family == "del"}
    assert {i for i, a in admin.items() if a != "fail"} == {"DEL-CRLF-SPLIT"}
    assert admin["DEL-CRLF-SPLIT"] == "ok"
