#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/legacy-http2-order.sh NGINX PORT -- the legacy server sends the header
# blocks of HTTP/2 responses in the right order. The check comes from the pinned
# skeleton helpers (.github/actions/nginx-core).
#
# Env: CT_NGINX_CORE (nginx_core.py). Exit: that of the check.
set -euo pipefail

nginx="${1:?usage: legacy-http2-order.sh NGINX PORT}"
port="${2:?usage: legacy-http2-order.sh NGINX PORT}"
tools="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

core="$(python3 "$tools/nginx_core.py" --stage "$work")"
PYTHONPATH="$tools" python3 -B "$core/check_legacy_http2_order.py" --nginx-binary "$nginx" --port "$port"
