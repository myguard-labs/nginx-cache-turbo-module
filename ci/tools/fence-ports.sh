#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/fence-ports.sh OWN_BASE -- hold the test ports of every other CI job, so
# that Test::Nginx cannot pick one of them.
#
# With TEST_NGINX_RANDOMIZE, Test::Nginx takes any free port from 1988 to 65534. In
# the band of another job, that job's sweep would kill our server in the middle of a
# test. The bands come from the TEST_BASE_PORT values in .github/workflows/
# (port_bands.py), so a new job needs no edit here. OWN_BASE is the band of the caller
# and stays free.
#
# Returns when every port is bound. The holder stays for an hour, or until the job ends:
# start this after the last suite of the job that uses a band.
# Exit: 0 held, 1 no bands found or the holder did not start.
set -euo pipefail

own="${1:?usage: fence-ports.sh OWN_BASE}"
work="$(mktemp -d)"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# In the foreground: an error in the background process would go unseen.
PYTHONPATH=ci/tools python3 - "$own" >"$work/bands" <<'PY'
import glob
import sys

import port_bands

paths = glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")
bases = {start for _, _, base, width in port_bands.workflow_bands(paths)
         for start in range(base, base + width, port_bands.BAND_WIDTH)}
bases.discard(int(sys.argv[1]))
if not bases:
    sys.exit("fence-ports: no other bands in .github/workflows")
print(*sorted(bases), sep="\n")
PY

python3 - "$work/bands" "$work/ready" >"$work/log" 2>&1 <<'PY' &
import resource
import socket
import sys
import time

# One socket for each port: more than the usual limit of 1024.
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
with open(sys.argv[1], encoding="utf-8") as stream:
    bases = [int(line) for line in stream]
held = []
for port in (port for base in bases for port in range(base, base + 64)):
    holder = socket.socket()
    # 0.0.0.0, like the server under test: a loopback socket would not stop it. No
    # SO_REUSEADDR, which would let it share the port.
    try:
        holder.bind(("0.0.0.0", port))
        holder.listen(1)
        held.append(holder)
    except OSError:
        holder.close()  # Somebody else has it, so the suite cannot take it either.
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write(f"{len(held)} ports in {len(bases)} bands\n")
time.sleep(3600)
PY

for _ in $(seq 1 600); do
    [ ! -s "$work/ready" ] || { echo "fence-ports: holding $(cat "$work/ready")"; exit 0; }
    kill -0 "$!" 2>/dev/null || break
    sleep 0.1
done
echo "fence-ports: the holder did not get ready" >&2
cat "$work/log" >&2
exit 1
