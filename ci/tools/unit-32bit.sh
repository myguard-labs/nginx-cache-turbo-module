#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/unit-32bit.sh -- the unit tests of the arithmetic, built with gcc -m32,
# where pointers, size_t and time_t have 32 bits. Needs gcc-multilib.
#
# Exit: 0 passed, 1 a test failed or the compiler does not build for 32 bits.
set -euo pipefail

pointer_is() { echo "_Static_assert(sizeof(void *) == $1, \"\");" | gcc -m32 -x c -fsyntax-only - 2>/dev/null; }
# Both: a compiler that ignores -m32 or fails on everything must not pass.
if ! pointer_is 4 || pointer_is 8; then
    echo "unit-32bit: gcc -m32 does not give 32-bit code, install gcc-multilib" >&2
    exit 1
fi
EXPECT_TIME_T_BYTES=4 UNIT_CFLAGS=-m32 UNIT_WIDTH_ONLY=1 \
    bash "$(dirname "${BASH_SOURCE[0]}")/../tests/unit/run.sh"
