#!/usr/bin/env python3
"""Join the unsplit ASan observations without treating artifacts as receipts.

The runtime consumes its journal in-process. The runtime and child observer
report to the guard's direct parent over a fresh, Linux-local socket. The
separate fixture step obtains that parent's result through this attempt's
Actions step output, and only it can report a completed observation.
"""

import argparse
import hashlib
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
from collections import deque
from pathlib import Path

REQUESTED = dict.fromkeys((
    "fault_injection", "redis", "redis_auth", "redis_tls",
    "redis_tls_untrusted", "redis_tls_expired", "mc",
), True)
FIXTURES = REQUESTED.keys() | {"origin", "nginx"}
SESSION = "CT_ASAN_SESSION"
RUNNER_KEYS = ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RUNNER_NAME")
CREDENTIALS = struct.Struct("3i")


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _hex(value, length):
    return isinstance(value, str) and len(value) == length and all(
        c in "0123456789abcdef" for c in value)


def _pid(value):
    return type(value) is int and value > 0


def _digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(mode, binary):
    head = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], text=True).strip()
    runner = {key: os.environ[key] for key in RUNNER_KEYS}
    if (not _hex(head, 40) or head != os.environ["GITHUB_SHA"]
            or runner["GITHUB_JOB"] != f"asan-{mode}" or not all(runner.values())):
        raise ValueError("ASan checkout, mode or runner identity does not match")
    return {
        "commit": head, "mode": mode, "runner": runner,
        "workflow": _digest(".github/workflows/asan.yml"),
        "caller": _digest(Path(__file__).with_name("test_runtime.py")),
        "binary": _digest(binary),
    }


def _roster(roots):
    if not roots or len(roots) != len(set(roots)):
        raise ValueError("ASan roster must be nonempty and distinct")
    return {"count": len(roots), "sha256": hashlib.sha256(_encoded(roots)).hexdigest()}


def _expected_roster(tier):
    """The roster of one tier; a child run with the other tier cannot join."""
    from test_runtime import _expected_roots

    if tier not in ("full", "pr"):
        raise ValueError("unknown ASan roster tier")
    source = Path(__file__).with_name("test_runtime.py").read_bytes()
    return _roster(_expected_roots(source, {**REQUESTED, "full_roster": tier == "full"}))


def _address(session):
    return "\0ct-asan-" + session


def publish(kind, record):
    """Best-effort transport. The caller treats anything missing as incomplete."""
    session = os.environ.get(SESSION)
    if not session:
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.settimeout(1)
            sender.sendto(_encoded([kind, record]), _address(session))
    except OSError:
        pass  # The guard's result and suite exit must survive transport failure.


class RuntimeObservation:
    """Owned by this invocation of test_runtime, not by the serialized journal."""

    def __init__(self, args, roots):
        if (not args.outcome_dir or not args.fault_injection or not args.redis_server
                or not args.memcached_server or args.module or args.runner
                or args.single_process == args.sanitizer):
            raise ValueError("ASan observation requires the full static runtime request")
        self.identity = identity("single" if args.single_process else "multi", args.nginx_binary)
        self.run_id = os.environ.get("CT_OUTCOME_RUN_ID")
        if not _hex(self.run_id, 32):
            raise ValueError("ASan observation requires a live guard run ID")
        self.roots = roots
        self.roster = _roster(roots)
        self.fixtures = None
        self.journal = None

    def finished(self):
        if self.fixtures is not None and self.journal is not None:
            publish("runtime", {
                "identity": self.identity, "run_id": self.run_id, "parent": os.getppid(),
                "fixtures": self.fixtures, "roster": self.roster,
                "suite_return": True, "journal": self.journal,
            })


def _receive(receiver):
    """Read only complete messages queued before guard exit, with kernel sender PIDs."""
    nonblocking = socket.MSG_DONTWAIT
    for _ in range(3):  # Exactly two events. Do not drain an unbounded queue.
        try:
            data, ancillary, flags, _ = receiver.recvmsg(
                8192, socket.CMSG_SPACE(CREDENTIALS.size), nonblocking)
        except BlockingIOError:
            return
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(ancillary) != 1:
            raise ValueError("truncated or unowned ASan observation")
        level, kind, credentials = ancillary[0]
        if level != socket.SOL_SOCKET or kind != socket.SCM_CREDENTIALS:
            raise ValueError("ASan observation has no sender identity")
        pid, uid, _ = CREDENTIALS.unpack(credentials)
        if uid != os.getuid():
            raise ValueError("ASan observation sender has wrong UID")
        kind, record = json.loads(data)
        if not isinstance(record, dict):
            raise ValueError("invalid ASan observation record")
        yield kind, pid, record


def _runtime_matches(record, expected, roster):
    fixtures = record.get("fixtures")
    return (record.get("identity") == expected and record.get("roster") == roster
            and _hex(record.get("run_id"), 32)
            and record.get("suite_return") is True and _hex(record.get("journal"), 64)
            and isinstance(fixtures, dict) and fixtures.keys() == FIXTURES
            and all(_pid(pid) for pid in fixtures.values())
            and fixtures["fault_injection"] == fixtures["nginx"]
            and len(set(fixtures.values())) == len(FIXTURES) - 1)


def _join(events, guard_pid, expected, roster):
    if [kind for kind, _, _ in events] != ["runtime", "observer"]:
        raise ValueError("missing, duplicate or out-of-order live ASan observation")
    (_, runtime_pid, runtime), (_, observer_pid, observer) = events
    if (not _pid(guard_pid) or not _pid(runtime_pid)
            or not isinstance(runtime, dict) or not isinstance(observer, dict)
            or observer_pid != guard_pid or observer.get("observer_pid") != guard_pid
            or not _pid(observer.get("child_pid"))
            or observer["child_pid"] != runtime.get("parent")
            or runtime_pid in (guard_pid, observer["child_pid"])
            or observer.get("run_id") != runtime.get("run_id")
            or type(observer.get("returncode")) is not int or observer["returncode"] != 0
            or not _runtime_matches(runtime, expected, roster)
            or runtime["fixtures"]["origin"] != runtime_pid):
        raise ValueError("ASan fixture, roster, runtime or child observation mismatch")
    return {"runtime_pid": runtime_pid, "observer": observer, "runtime": runtime}


def _wait_guard(command, env):
    child = None
    pending = deque()
    draining = False

    def drain():
        nonlocal draining
        if child is None or draining:
            return
        # A callback during a send only appends. Recheck after releasing
        # draining so a callback at the empty-queue boundary is not stranded.
        while pending:
            draining = True
            try:
                while pending:
                    child.send_signal(pending.popleft())
            finally:
                draining = False

    def forward(signum, _frame):
        pending.append(signum)
        drain()

    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, forward)
        guard = subprocess.Popen(command, env=env)
        try:
            child = guard
            drain()
        finally:
            code = guard.wait()
        return guard.pid, code
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def run(mode, binary, log, command, tier="full"):
    expected = identity(mode, binary)
    roster = _expected_roster(tier)
    session = secrets.token_hex(16)
    env = dict(os.environ, CT_OUTCOME_OBSERVE="1", **{SESSION: session})
    env.pop("GITHUB_OUTPUT", None)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        receiver.bind(_address(session))
        pid, code = _wait_guard(command, env)
        print(f"ASAN GUARD wait={code}", flush=True)
        if code:
            return 128 - code if code < 0 else code
        try:
            receipt = _join(list(_receive(receiver)), pid, expected, roster)
            receipt.update(session=session, guard_wait=code, log=_digest(log))
            with Path(os.environ["GITHUB_OUTPUT"]).open("ab") as output:
                output.write(b"observation=" + _encoded(receipt) + b"\n")
        except (OSError, ValueError, TypeError) as error:
            # Keep the existing separate gate eligible after an actual zero
            # guard wait. Without a step output it cannot accept this run.
            print(f"ASAN OBSERVATION incomplete: {error}", flush=True)
    return 0


def gate(mode, binary, log, tier="full"):
    expected = identity(mode, binary)
    code = subprocess.run(
        ["bash", "ci/tools/assert-fixtures.sh", log], check=False).returncode
    print(f"ASAN FIXTURE GATE wait={code}", flush=True)
    if code:
        return 128 - code if code < 0 else code
    # This value comes from a named step of this job, never an artifact or a
    # path set by the guarded process. No step output means no observed chain.
    receipt = json.loads(os.environ["CT_ASAN_RUNTIME"])
    if (not isinstance(receipt, dict) or not _hex(receipt.get("session"), 32)
            or type(receipt.get("guard_wait")) is not int or receipt["guard_wait"] != 0
            or receipt.get("log") != _digest(log)):
        raise ValueError("ASan guard or tee log observation mismatch")
    observer, runtime = receipt["observer"], receipt["runtime"]
    if not isinstance(observer, dict):
        raise ValueError("invalid ASan observer record")
    _join([("runtime", receipt["runtime_pid"], runtime),
           ("observer", observer["observer_pid"], observer)],
          observer["observer_pid"], expected, _expected_roster(tier))
    receipt["fixture_gate_wait"] = code
    print("ASAN OBSERVED " + _encoded(receipt).decode(), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("run", "gate"))
    parser.add_argument("mode", choices=("single", "multi"))
    parser.add_argument("--roster", choices=("full", "pr"), default="full",
                        help="expected runtime roster tier; pass it before the guard command")
    parser.add_argument("binary")
    parser.add_argument("log")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.stage == "run" and args.command:
            return run(args.mode, args.binary, args.log, args.command, args.roster)
        if args.stage == "gate" and not args.command:
            return gate(args.mode, args.binary, args.log, args.roster)
        raise ValueError("the run stage requires a guard command; gate takes none")
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ASAN OBSERVATION incomplete: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
