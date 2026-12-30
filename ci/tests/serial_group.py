"""Which ci/tests may run side by side under pytest-xdist.

A pytest plugin, loaded by lint.yml with -p ci.tests.serial_group. It is
not a conftest.py, so it does not touch the pytest runs of other CI lanes.
The job runs this directory with several workers and --dist=loadgroup.
Every test matched by SERIAL goes to one xdist group, so one worker runs them
one after the other. All other tests are spread over the workers.
test_serial_group.py fails when a file starts to signal processes, bind a port,
change directory or set a time limit and is not listed here.
"""

import pytest

# "file" or "file::Class" -> why two of these must not run at the same time.
SERIAL = {
    "test_abort_fixture_ping.py": "upper time limits on real socket reads",
    "test_child_termination.py": "children die by signal; the exit status is checked",
    "test_fuzz_targets_registry.py": "writes generated includes into ci/fuzz",
    "test_guard_lifecycle.py": "real guards, signals to them, cleanup deadlines",
    "test_hang_guard_capture.py": "signals to real processes, cleanup deadlines",
    "test_nginx_group_kill.py": "kills process groups and reads /proc for members",
    "test_precommit_tests.py::AreaShards": "signals shard process groups, bounded stop",
    "test_precommit_tests.py::PortFence": "binds fixed ports, kills the group of its own script",
    "test_stats_vhost_registry_fixture.py": "real process group leader, group probes",
}

# Lines like that which may run in parallel: "file::Class", "file::function" or
# "file" (module level) -> (number of matching lines, why). Counted per unit, so
# that a line which leaves a serial class, or a new one, fails until someone has
# looked at it. Lines inside a SERIAL entry are not counted.
PARALLEL = {
    "test_abort_fixture_accounting.py::ProxyCase": (1, "binds port 0"),
    "test_admin_fixture_contract.py::test_head_wire_reads_body": (1, "binds port 0"),
    "test_admin_fixture_contract.py::test_shutdown_reaps_real_process": (1, "stops own child"),
    "test_admin_fixture_contract.py::test_shutdown_normal_and_already_exited":
        (1, "stops own child"),
    "test_asan_observation.py::_free_port": (1, "binds port 0"),
    "test_asan_observation.py::_free_bands": (2, "claims a name per port; frees the ports again"),
    "test_asan_observation.py::GuardSignalForwarding": (11, "signal calls are mocks or own child"),
    "test_backend_outage_log.py::OutageServer": (1, "no collected test"),
    "test_drop_reply_memcached_stop.py::DropReplyMemcachedStopTest": (3, "binds port 0"),
    "test_identity_probe_transport.py::NoSecretsInOutput": (1, "binds port 0"),
    "test_origin_deception_route.py::DeceptionRouteTests": (1, "binds port 0"),
    "test_phase_accounting.py::_free_port": (1, "binds port 0"),
    "test_precommit_tests.py": (6, "text of launchers that AreaShards runs"),
    "test_precommit_tests.py::RunNamedShardTmp": (1, "binds port 0"),
    "test_runtime_shards.py": (2, "planted code: its own run kills itself or its child"),
    "test_runtime_shards.py::GroupedRun": (1, "send_signal is a mock"),
    "test_shutdown_capture.py::ShutdownCapture": (3, "killpg is a mock"),
    "test_stats_endpoint.py::main": (1, "no collected test"),
    "test_stats_scrapers.py::_main_run": (1, "signals only its own worker process"),
    "test_stats_scrapers.py::test_a_signal_mid_run_still_runs_the_cleanup":
        (3, "signals only its own worker process"),
    "test_stats_vhost_cache.py::reserve_ports": (1, "no collected test"),
    "test_stats_vhost_cache.py::Peer": (1, "no collected test"),
    "test_stats_vhost_registry.py::free_ports": (1, "no collected test"),
    "test_stats_vhost_registry.py::owned_group_alive": (1, "no collected test"),
    "test_stats_vhost_registry.py::kill_and_reap": (1, "no collected test"),
    "test_stats_vhost_registry.py::Server": (5, "no collected test"),
}

# Outside SERIAL, a .bind() must take port 0, written as a literal in the call.
# These units bind another way: unit -> (number of such lines, why).
FIXED = {
    "test_drop_reply_memcached_stop.py::DropReplyMemcachedStopTest":
        (2, "rebinds the address that a port 0 bind gave"),
    "test_asan_observation.py::_free_bands": (2, "claims a name and a port no other run holds"),
    "test_stats_endpoint.py::main": (1, "no collected test"),
}


def serial_key(filename, classname):
    """The SERIAL entry that covers a test, or None."""
    for key in (filename, f"{filename}::{classname}"):
        if key in SERIAL:
            return key
    return None


def pytest_configure(config):
    # Registered here too, so a run without pytest-xdist does not warn.
    config.addinivalue_line("markers", "xdist_group(name): tests kept on one xdist worker")


# tryfirst: xdist reads the marker in its own collection hook, which must run later.
@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    for item in items:
        cls = getattr(item, "cls", None)
        if serial_key(item.path.name, cls.__name__ if cls else ""):
            item.add_marker(pytest.mark.xdist_group("serial"))
