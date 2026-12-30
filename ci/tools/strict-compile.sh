#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/strict-compile.sh TREE -- compile every src/*.c with gcc and clang and more
# warnings than nginx uses, each of them an error. The two find different things.
#
# TREE is a configured nginx tree (.build/nginx-VERSION); its Makefile gives the flags.
# Exit: 0 clean, 1 a warning or no sources, 2 no Makefile in TREE.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tree="${1:?usage: strict-compile.sh TREE}"
[ -f "$tree/objs/Makefile" ] || { echo "strict-compile: no objs/Makefile in $tree" >&2; exit 2; }
out="$(mktemp -d)"
trap 'rm -rf "${out:?}"' EXIT

# variable NAME: its value in the Makefile, continuation lines included.
variable() {
    awk -v name="$1" '
        !found && $0 ~ "^" name "[[:space:]]*=" { found = 1; sub("^" name "[[:space:]]*=[[:space:]]*", "") }
        found { more = /\\$/; sub(/\\$/, ""); printf "%s ", $0; if (!more) exit }' "$tree/objs/Makefile"
}
read -ra cflags <<<"$(variable CFLAGS)"
read -ra includes <<<"$(variable ALL_INCS)"
[ "${#includes[@]}" -gt 0 ] || { echo "strict-compile: no ALL_INCS in $tree/objs/Makefile" >&2; exit 2; }

shopt -s nullglob
sources=("$root"/src/*.c)
[ "${#sources[@]}" -gt 0 ] || { echo "strict-compile: no sources in $root/src" >&2; exit 1; }
cd "$tree"
rc=0
for cc in gcc clang; do
    for src in "${sources[@]}"; do
        "$cc" -c -fPIC "${cflags[@]}" -Wall -Wextra -Wshadow -Wstrict-prototypes \
            -Wstrict-aliasing -Wunreachable-code -Werror -Wno-unused-parameter \
            "${includes[@]}" "$src" -o "$out/object.o" || { echo "FAIL $cc $(basename "$src")" >&2; rc=1; }
    done
done
[ "$rc" -ne 0 ] || echo "strict-compile: ${#sources[@]} files clean with gcc and clang"
exit "$rc"
