#!/usr/bin/env python3
"""Exercise actual nginx configuration parsing and final-location eligibility."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from test_runtime_base import config_check_env  # pylint: disable=wrong-import-position
from test_stats_endpoint import nginx_quote  # pylint: disable=wrong-import-position

# The repository tools directory must precede this import.


def validate_case_names(cases):
    """Reject ambiguous output ownership before any native process starts."""
    seen = set()
    for name, *_ in cases:
        if name in seen:
            raise ValueError(f"duplicate vhost configuration case name: {name}")
        seen.add(name)


def configuration_cases():
    short = "a" * 255
    long = "a" * 256
    return [
        (
            "legacy-bad-admission",
            "admission=maybe",
            "server { listen 127.0.0.1:22980; }",
            False,
        ),
        ("default", "", "server { listen 127.0.0.1:22980; cache_turbo main; }", True),
        *[
            (
                f"capacity{n}",
                f"vhosts={n}",
                "server { listen 127.0.0.1:22980; cache_turbo main; }",
                True,
            )
            for n in (0, 1, 64, 1024)
        ],
        ("upperbound1025", "vhosts=1025", "", False),
        ("negative", "vhosts=-1", "", False),
        ("empty-capacity", "vhosts=", "", False),
        ("duplicate-capacity", "vhosts=1 vhosts=2", "", False),
        (
            "combined-options",
            "vhosts=64 admission=on",
            "server { listen 127.0.0.1:22980; cache_turbo main; }",
            True,
        ),
        ("reversed-options", "admission=off vhosts=1", "", True),
        ("duplicate-admission", "admission=on admission=off", "", False),
        (
            "auto255",
            "",
            f"server {{ listen 127.0.0.1:22980; server_name {short}; cache_turbo main; }}",
            True,
        ),
        (
            "auto256",
            "",
            f"server {{ listen 127.0.0.1:22980; server_name {long}; cache_turbo main; }}",
            False,
        ),
        (
            "disabled0-long-auto",
            "vhosts=0",
            f"server {{ listen 127.0.0.1:22980; server_name {long}; cache_turbo main; }}",
            True,
        ),
        (
            "cacheoff",
            "",
            f"server {{ listen 127.0.0.1:22980; server_name {long}; cache_turbo off; }}",
            True,
        ),
        (
            "adminonly",
            "",
            (
                f"server {{ listen 127.0.0.1:22980; server_name {long}; "
                "location /stats { cache_turbo_admin main; } }"
            ),
            True,
        ),
        (
            "override255",
            "",
            f"server {{ listen 127.0.0.1:22980; cache_turbo_vhost {short}; cache_turbo main; }}",
            True,
        ),
        (
            "override256-disabled",
            "vhosts=0",
            f"server {{ listen 127.0.0.1:22980; cache_turbo_vhost {long}; }}",
            False,
        ),
        (
            "override-variable",
            "vhosts=0",
            'server { listen 127.0.0.1:22980; cache_turbo_vhost "$host"; }',
            False,
        ),
        (
            "override-empty",
            "",
            'server { listen 127.0.0.1:22980; cache_turbo_vhost ""; }',
            False,
        ),
        (
            "override-duplicate",
            "",
            "server { listen 127.0.0.1:22980; cache_turbo_vhost one; cache_turbo_vhost two; }",
            False,
        ),
        (
            "location-context",
            "",
            "server { listen 127.0.0.1:22980; location / { cache_turbo_vhost one; } }",
            False,
        ),
        (
            "empty-core",
            "",
            'server { listen 127.0.0.1:22980; server_name ""; cache_turbo main; }',
            True,
        ),
        (
            "leading-dot-core",
            "",
            (
                "server { listen 127.0.0.1:22980; "
                "server_name .MiXeD.Example alias.example; cache_turbo main; }"
            ),
            True,
        ),
        (
            "wildcard-core",
            "",
            "server { listen 127.0.0.1:22980; server_name *.MiXeD.Example; cache_turbo main; }",
            True,
        ),
        (
            "regex-core",
            "",
            (
                'server { listen 127.0.0.1:22980; server_name "~^MiXeD[.]example$"; '
                "cache_turbo main; }"
            ),
            True,
        ),
        (
            "inherited-named-regex",
            "",
            (
                "server { listen 127.0.0.1:22980; server_name first; cache_turbo main; "
                "location / { location /nested { } } location @named { } "
                "location ~ regex { } } server { listen 127.0.0.1:22981; "
                "server_name second; cache_turbo main; location / { } }"
            ),
            True,
        ),
        (
            "derived-leading-dot255",
            "",
            f"server {{ listen 127.0.0.1:22980; server_name .{short}; cache_turbo main; }}",
            True,
        ),
        (
            "override255-reordered",
            "",
            f"server {{ listen 127.0.0.1:22980; cache_turbo main; cache_turbo_vhost {short}; }}",
            True,
        ),
        (
            "override256-disabled0",
            "vhosts=0",
            f"server {{ listen 127.0.0.1:22980; cache_turbo main; cache_turbo_vhost {long}; }}",
            False,
        ),
        (
            "override-variable-enabled",
            "",
            "server { listen 127.0.0.1:22980; cache_turbo_vhost $host; }",
            False,
        ),
        (
            "override-dollar-disabled0",
            "vhosts=0",
            "server { listen 127.0.0.1:22980; cache_turbo_vhost literal$dollar; }",
            False,
        ),
        (
            "vhosts-duplicate",
            "vhosts=1 vhosts=1",
            "server { listen 127.0.0.1:22980; }",
            False,
        ),
        (
            "admission-duplicate",
            "admission=on admission=off",
            "server { listen 127.0.0.1:22980; }",
            False,
        ),
        (
            "combined-options-reversed",
            "admission=off vhosts=1024",
            "server { listen 127.0.0.1:22980; cache_turbo main; }",
            True,
        ),
        (
            "unresolved-forward",
            "",
            "server { listen 127.0.0.1:22980; cache_turbo missing; }",
            False,
        ),
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nginx-binary", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    rows = []
    cases = configuration_cases()
    validate_case_names(cases)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, options, server, success in cases:
        directory = args.output / name
        directory.mkdir()
        (directory / "logs").mkdir()
        config = directory / "nginx.conf"
        # The declaration follows references deliberately; real merge resolves it.
        config.write_text(
            f"load_module {nginx_quote(args.module)};\n"
            f"pid {nginx_quote(directory / 'nginx.pid')};\n"
            f"error_log {nginx_quote(directory / 'error.log')} notice;\nevents {{}}\n"
            "http { server_names_hash_bucket_size 1024; "
            + server
            + f" cache_turbo_zone name=main 1m {options}; }}\n"
        )
        command = [
            str(args.nginx_binary),
            "-p",
            str(directory),
            "-c",
            str(config),
            "-t",
        ]
        result = subprocess.run(
            command, env=config_check_env(), capture_output=True, text=True, check=False
        )
        (directory / "output.log").write_text(result.stdout + result.stderr)
        row = {
            "name": name,
            "command": command,
            "exit": result.returncode,
            "expected_success": success,
            "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        }
        rows.append(row)
        (args.output / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
        assert result.returncode == (0 if success else 1), (name, result.returncode,
                                                           result.stdout, result.stderr)
        if name == "legacy-bad-admission":
            assert (
                'cache_turbo_zone: bad admission value "admission=maybe"'
                in result.stderr
            )
    print(f"vhost configuration: {len(rows)} actual nginx -t cases passed")


if __name__ == "__main__":
    os.environ.pop("OPENROUTER_API_KEY", None)
    main()
