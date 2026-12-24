#!/usr/bin/env python3
"""Join the runtime observations of one mode without treating artifacts as receipts.

The runtime consumes its journal in-process. The runtime and child observer
report to the guard's direct parent over a fresh, Linux-local socket. The
separate fixture step obtains that parent's result through this attempt's
Actions step output, and only it can report a completed observation.

With --shards N the roster is cut into N groups (runtime_split.py). Each group
gets its own guard, log and socket. @GROUP@ in the log name, the guard command
and CT_TEST_BREADCRUMB becomes the group number, 1 to N. The one receipt of the
step then holds N group receipts, and it is only accepted when they are the N
different slices that together are the full roster.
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
import sys
from collections import Counter, deque
from pathlib import Path

from runtime_split import MAX_GROUPS, read_times, split

REQUESTED = dict.fromkeys((
    "fault_injection", "redis", "redis_auth", "redis_tls",
    "redis_tls_untrusted", "redis_tls_expired", "mc",
), True)
FIXTURES = REQUESTED.keys() | {"origin", "nginx"}
SESSION = "CT_ASAN_SESSION"
RUNNER_KEYS = ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "RUNNER_NAME")
CREDENTIALS = struct.Struct("3i")
GROUP = "@GROUP@"
BREADCRUMB = "CT_TEST_BREADCRUMB"
# mode: (job, workflow). "debug" is the plain build with the module as a file.
MODES = {
    "single": ("asan-single", "asan.yml"),
    "multi": ("asan-multi", "asan.yml"),
    "debug": ("build", "build-test.yml"),
}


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


def _label(mode):
    return "RUNTIME" if mode == "debug" else "ASAN"


def identity(mode, binary, module=None):
    head = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], text=True).strip()
    runner = {key: os.environ[key] for key in RUNNER_KEYS}
    job, workflow = MODES[mode]
    if (not _hex(head, 40) or head != os.environ["GITHUB_SHA"]
            or runner["GITHUB_JOB"] != job or not all(runner.values())
            or (module is None) != (mode != "debug")):
        raise ValueError("ASan checkout, mode or runner identity does not match")
    result = {
        "commit": head, "mode": mode, "runner": runner,
        "workflow": _digest(Path(".github/workflows") / workflow),
        "caller": _digest(Path(__file__).with_name("test_runtime.py")),
        "binary": _digest(binary),
    }
    if module is not None:
        result["module"] = _digest(module)
    return result


def _roster(roots):
    if not roots or len(roots) != len(set(roots)):
        raise ValueError("ASan roster must be nonempty and distinct")
    return {"count": len(roots), "sha256": hashlib.sha256(_encoded(roots)).hexdigest()}


def _expected_roots_of(tier):
    from test_runtime import _expected_roots

    if tier not in ("full", "pr"):
        raise ValueError("unknown ASan roster tier")
    source = Path(__file__).with_name("test_runtime.py").read_bytes()
    return _expected_roots(source, {**REQUESTED, "full_roster": tier == "full"})


def _expected_roster(tier):
    """The roster of one tier; a child run with the other tier cannot join."""
    return _roster(_expected_roots_of(tier))


def _expected_groups(tier, mode, shards):
    """Cut the full roster here too, so no group can choose what it had to run."""
    roots = _expected_roots_of(tier)
    groups = split(roots, read_times(mode), shards)
    if Counter(name for group in groups for name in group) != Counter(roots):
        raise ValueError("the groups are not the full roster")
    return groups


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
                or not args.memcached_server or args.runner
                or (args.single_process or args.sanitizer if args.module
                    else args.single_process == args.sanitizer)):
            raise ValueError("ASan observation requires the full static runtime request")
        mode = "debug" if args.module else "single" if args.single_process else "multi"
        self.identity = identity(mode, args.nginx_binary, args.module)
        self.shard = list(args.shard) if args.shard else None
        self.run_id = os.environ.get("CT_OUTCOME_RUN_ID")
        if not _hex(self.run_id, 32):
            raise ValueError("ASan observation requires a live guard run ID")
        self.roots = roots
        self.roster = _roster(roots)
        self.fixtures = None
        self.journal = None

    def finished(self):
        if self.fixtures is not None and self.journal is not None:
            record = {
                "identity": self.identity, "run_id": self.run_id, "parent": os.getppid(),
                "fixtures": self.fixtures, "roster": self.roster,
                "suite_return": True, "journal": self.journal,
            }
            if self.shard:
                record["shard"] = self.shard
            publish("runtime", record)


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


def _runtime_matches(record, expected, roster, shard):
    fixtures = record.get("fixtures")
    return (record.get("identity") == expected and record.get("roster") == roster
            and record.get("shard") == shard
            and _hex(record.get("run_id"), 32)
            and record.get("suite_return") is True and _hex(record.get("journal"), 64)
            and isinstance(fixtures, dict) and fixtures.keys() == FIXTURES
            and all(_pid(pid) for pid in fixtures.values())
            and fixtures["fault_injection"] == fixtures["nginx"]
            and len(set(fixtures.values())) == len(FIXTURES) - 1)


def _join(events, guard_pid, expected, roster, shard=None):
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
            or not _runtime_matches(runtime, expected, roster, shard)
            or runtime["fixtures"]["origin"] != runtime_pid):
        raise ValueError("ASan fixture, roster, runtime or child observation mismatch")
    return {"runtime_pid": runtime_pid, "observer": observer, "runtime": runtime}


def _wait_guards(launches):
    """Start every (command, environment), wait for all, return (pid, code) of each."""
    guards = []
    pending = deque()
    draining = False

    def drain():
        nonlocal draining
        if not guards or draining:
            return
        # A callback during a send only appends. Recheck after releasing
        # draining so a callback at the empty-queue boundary is not stranded.
        while pending:
            draining = True
            try:
                while pending:
                    signum = pending.popleft()
                    for guard in guards:
                        guard.send_signal(signum)
            finally:
                draining = False

    def forward(signum, _frame):
        pending.append(signum)
        drain()

    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, forward)
        started = []
        codes = []
        try:
            for command, env in launches:
                started.append(subprocess.Popen(command, env=env))
            guards.extend(started)
            drain()
        finally:
            if len(started) < len(launches):
                for guard in started:  # A run without all its groups is void.
                    guard.terminate()
            codes.extend(guard.wait() for guard in started)
        return [(guard.pid, code) for guard, code in zip(started, codes, strict=True)]
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _guard_env(session):
    env = dict(os.environ, CT_OUTCOME_OBSERVE="1", **{SESSION: session})
    env.pop("GITHUB_OUTPUT", None)
    return env


def _status(code):
    return 128 - code if code < 0 else code


def run(mode, binary, log, command, tier="full", module=None):
    expected = identity(mode, binary, module)
    roster = _expected_roster(tier)
    session = secrets.token_hex(16)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        receiver.bind(_address(session))
        (pid, code), = _wait_guards([(command, _guard_env(session))])
        print(f"{_label(mode)} GUARD wait={code}", flush=True)
        if code:
            return _status(code)
        try:
            receipt = _join(list(_receive(receiver)), pid, expected, roster)
            receipt.update(session=session, guard_wait=code, log=_digest(log))
            _output(receipt)
        except (OSError, ValueError, TypeError) as error:
            # Keep the existing separate gate eligible after an actual zero
            # guard wait. Without a step output it cannot accept this run.
            print(f"{_label(mode)} OBSERVATION incomplete: {error}", flush=True)
    return 0


def _output(receipt):
    with Path(os.environ["GITHUB_OUTPUT"]).open("ab") as output:
        output.write(b"observation=" + _encoded(receipt) + b"\n")


def _group_launch(command, index, session):
    env = _guard_env(session)
    if BREADCRUMB in env:
        env[BREADCRUMB] = env[BREADCRUMB].replace(GROUP, str(index))
    return [word.replace(GROUP, str(index)) for word in command], env


def _join_groups(receipts, expected, tier, shards):
    """Accept exactly one receipt of each group of this run, and nothing else."""
    groups = _expected_groups(tier, expected["mode"], shards)
    if not isinstance(receipts, list) or len(receipts) != shards:
        raise ValueError(f"expected {shards} group receipts")
    for index, (receipt, roots) in enumerate(zip(receipts, groups, strict=True), 1):
        if (not isinstance(receipt, dict) or not _hex(receipt.get("session"), 32)
                or type(receipt.get("guard_wait")) is not int or receipt["guard_wait"] != 0
                or not _hex(receipt.get("log"), 64)):
            raise ValueError(f"group {index}: invalid receipt")
        observer = receipt["observer"]
        if not isinstance(observer, dict):
            raise ValueError(f"group {index}: invalid observer record")
        runtime = receipt["runtime"]
        if isinstance(runtime, dict) and runtime.get("identity") != expected:
            raise ValueError(f"group {index}: receipt of another run, tree or build")
        if isinstance(runtime, dict) and runtime.get("shard") != [index, shards]:
            raise ValueError(f"group {index}: receipt of another group")
        try:
            _join([("runtime", receipt["runtime_pid"], receipt["runtime"]),
                   ("observer", observer["observer_pid"], observer)],
                  observer["observer_pid"], expected, _roster(roots), [index, shards])
        except ValueError as error:
            raise ValueError(f"group {index}: {error}") from error
    for what, values in (
            ("session", [r["session"] for r in receipts]),
            ("run", [r["observer"]["run_id"] for r in receipts]),
            ("journal", [r["runtime"]["journal"] for r in receipts]),
            ("process", [pid for r in receipts for pid in (
                r["runtime_pid"], r["observer"]["observer_pid"], r["observer"]["child_pid"],
                *(set(r["runtime"]["fixtures"].values()) - {r["runtime_pid"]}))])):
        if len(values) != len(set(values)):
            raise ValueError(f"two group receipts share one {what}")
    return {"shards": shards, "roster": _expected_roster(tier), "groups": receipts}


def _replay(logs, codes):
    """Print each group's log in one piece, the failed groups last."""
    for index in sorted(range(len(logs)), key=lambda i: codes[i] != 0):
        print(f"===== GROUP {index + 1}/{len(logs)} wait={codes[index]} log={logs[index]}",
              flush=True)
        try:
            with Path(logs[index]).open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    print(line, end="")
        except OSError as error:
            print(f"no log: {error}")
        sys.stdout.flush()


def _last_test(index):
    """The breadcrumb of one group: "name cursor" while it runs, then "DONE name"."""
    path = os.environ.get(BREADCRUMB, "").replace(GROUP, str(index))
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip() or "unknown"
    except OSError:
        return "unknown"


def run_groups(mode, binary, log, command, shards, tier="full", module=None):
    """Run one guard per group at the same time and join their receipts.

    Every group runs to its own end, also when another one failed. The result
    is 0 only when all guards ended with 0 and the joined receipt is complete.
    """
    if GROUP not in log or not any(GROUP in word for word in command):
        raise ValueError(f"the log and the guard command must contain {GROUP}")
    if GROUP not in os.environ.get(BREADCRUMB, GROUP):
        raise ValueError(f"{BREADCRUMB} must contain {GROUP}")
    expected = identity(mode, binary, module)
    _expected_groups(tier, mode, shards)
    sessions = [secrets.token_hex(16) for _ in range(shards)]
    logs = [log.replace(GROUP, str(index)) for index in range(1, shards + 1)]
    receivers = []
    try:
        for session in sessions:
            receivers.append(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
            receivers[-1].setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            receivers[-1].bind(_address(session))
        waits = _wait_guards([_group_launch(command, index, session)
                              for index, session in enumerate(sessions, 1)])
        _replay(logs, [code for _, code in waits])
        for index, (_, code) in enumerate(waits, 1):
            print(f"{_label(mode)} GUARD group={index}/{shards} wait={code}", flush=True)
            if code:  # A killed or hung group may have no other line that names it.
                print(f"{_label(mode)} GUARD group={index}/{shards} last test: "
                      f"{_last_test(index)}", flush=True)
        failed = [code for _, code in waits if code]
        if failed:
            return _status(failed[0])
        receipts = []
        for index, (receiver, (pid, code)) in enumerate(zip(receivers, waits, strict=True)):
            events = list(_receive(receiver))
            if [kind for kind, _, _ in events] != ["runtime", "observer"] or events[1][1] != pid:
                raise ValueError(f"group {index + 1}: missing, duplicate or foreign receipt")
            receipts.append({
                "runtime_pid": events[0][1], "runtime": events[0][2], "observer": events[1][2],
                "session": sessions[index], "guard_wait": code, "log": _digest(logs[index]),
            })
        _output(_join_groups(receipts, expected, tier, shards))
    finally:
        for receiver in receivers:
            receiver.close()
    return 0


def _fixture_gate(mode, log):
    code = subprocess.run(
        ["bash", "ci/tools/assert-fixtures.sh", log], check=False).returncode
    print(f"{_label(mode)} FIXTURE GATE wait={code}", flush=True)
    return code


def gate_groups(mode, binary, log, shards, tier="full", module=None):
    """Check the joined receipt of the earlier step again, against this checkout."""
    if GROUP not in log:
        raise ValueError(f"the log must contain {GROUP}")
    expected = identity(mode, binary, module)
    logs = [log.replace(GROUP, str(index)) for index in range(1, shards + 1)]
    codes = [_fixture_gate(mode, name) for name in logs]
    if any(codes):
        return _status(next(code for code in codes if code))
    if not os.environ.get("CT_ASAN_RUNTIME"):
        raise ValueError("the run step gave no joined receipt, see its output")
    receipt = json.loads(os.environ["CT_ASAN_RUNTIME"])
    if not isinstance(receipt, dict):
        raise ValueError("invalid joined receipt")
    if receipt != _join_groups(receipt.get("groups"), expected, tier, shards):
        raise ValueError("the joined receipt is not the full roster")
    if [group["log"] for group in receipt["groups"]] != [_digest(name) for name in logs]:
        raise ValueError("a group log is not the one of its receipt")
    receipt["fixture_gate_wait"] = 0
    print(f"{_label(mode)} OBSERVED " + _encoded(receipt).decode(), flush=True)
    return 0


def gate(mode, binary, log, tier="full", module=None):
    expected = identity(mode, binary, module)
    code = _fixture_gate(mode, log)
    if code:
        return _status(code)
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
    print(f"{_label(mode)} OBSERVED " + _encoded(receipt).decode(), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("run", "gate"))
    parser.add_argument("mode", choices=tuple(MODES))
    parser.add_argument("--roster", choices=("full", "pr"), default="full",
                        help="expected runtime roster tier; pass it before the guard command")
    parser.add_argument("--shards", type=int, choices=range(1, MAX_GROUPS + 1), metavar="N",
                        help="run the roster in N groups; pass it before the guard command")
    parser.add_argument("--module", help="the module file, for mode debug only")
    parser.add_argument("binary")
    parser.add_argument("log")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.stage == "run" and args.command:
            if args.shards:
                return run_groups(args.mode, args.binary, args.log, args.command,
                                  args.shards, args.roster, args.module)
            return run(args.mode, args.binary, args.log, args.command, args.roster, args.module)
        if args.stage == "gate" and not args.command:
            if args.shards:
                return gate_groups(args.mode, args.binary, args.log, args.shards,
                                   args.roster, args.module)
            return gate(args.mode, args.binary, args.log, args.roster, args.module)
        raise ValueError("the run stage requires a guard command; gate takes none")
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{_label(args.mode)} OBSERVATION incomplete: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
