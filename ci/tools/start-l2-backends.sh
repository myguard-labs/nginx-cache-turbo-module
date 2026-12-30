#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/start-l2-backends.sh REDIS_PORT MEMCACHED_PORT -- start a Redis and a
# memcached on 127.0.0.1 for the soak, and wait until both answer.
#
# They stay until the job ends. Exit: 0 both answer, 1 one does not.
set -euo pipefail

redis="${1:?usage: start-l2-backends.sh REDIS_PORT MEMCACHED_PORT}"
memcached="${2:?usage: start-l2-backends.sh REDIS_PORT MEMCACHED_PORT}"
user=()
[ "$(id -u)" -ne 0 ] || user=(-u nobody) # memcached refuses to run as root

redis-server --bind 127.0.0.1 --port "$redis" --save '' --appendonly no --daemonize yes >/dev/null
memcached -l 127.0.0.1 -p "$memcached" "${user[@]}" -d
for _ in $(seq 1 100); do
    if [ "$(redis-cli -h 127.0.0.1 -p "$redis" ping 2>/dev/null)" = PONG ] &&
        printf 'version\r\nquit\r\n' | timeout 2 nc 127.0.0.1 "$memcached" 2>/dev/null | grep '^VERSION' >/dev/null; then
        echo "start-l2-backends: Redis on $redis, memcached on $memcached"
        exit 0
    fi
    sleep 0.1
done
echo "start-l2-backends: Redis on $redis or memcached on $memcached does not answer" >&2
exit 1
