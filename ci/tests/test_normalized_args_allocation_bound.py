# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compiler-backed 32-bit token-array allocation bound controls."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "src/ngx_http_cache_turbo_module.c"
GUARD = "if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_http_cache_turbo_tok_t))"
ALLOCATION = "toks = ngx_palloc(r->pool, n * sizeof(ngx_http_cache_turbo_tok_t));"
GUARD_MARKER = "/* @PRODUCTION_GUARD@ */"
# The harness compiles the production guard and its rejection branch verbatim.
# Test-local definitions model the 32-bit width: NGX_MAX_SIZE_T_VALUE is the
# 32-bit maximum and the token is the 12-byte 32-bit layout.  This checks the
# branch at the modeled width, not the production size_t width.
CONTROL = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NGX_OK                0
#define NGX_ERROR             -1
#define NGX_MAX_SIZE_T_VALUE  UINT32_MAX

typedef struct {
    uint32_t  data;
    uint32_t  len;
    uint32_t  nlen;
} ngx_http_cache_turbo_tok_t;

#define TOK_SIZE_32 ((uint32_t) sizeof(ngx_http_cache_turbo_tok_t))

static int
token_bytes(uint32_t n, uint32_t *bytes)
{
#ifndef BYPASS_GUARD
    /* @PRODUCTION_GUARD@ */
#endif

    *bytes = n * TOK_SIZE_32;
    return NGX_OK;
}

int
main(int argc, char **argv)
{
    uint32_t  bytes = UINT32_C(0xa5a5a5a5);
    uint32_t  limit = UINT32_MAX / TOK_SIZE_32;
    int       rc;

    if (argc != 2 || TOK_SIZE_32 != 12u) {
        return 64;
    }

    if (strcmp(argv[1], "positive") == 0) {
        rc = token_bytes(64, &bytes);
        return rc == NGX_OK && bytes == 768 ? 0 : 1;
    }

    if (strcmp(argv[1], "boundary") == 0) {
        rc = token_bytes(limit, &bytes);
        return rc == NGX_OK && bytes == limit * TOK_SIZE_32 ? 0 : 1;
    }

    if (strcmp(argv[1], "excess") == 0) {
        rc = token_bytes(limit + 1, &bytes);
        if (rc == NGX_ERROR && bytes == UINT32_C(0xa5a5a5a5)) {
            return 0;
        }

        fprintf(stderr,
                "token allocation guard bypassed: n=%u bytes=%u rc=%d\n",
                limit + 1, bytes, rc);
        return 1;
    }

    return 64;
}
"""


def production_guard(text: str) -> str:
    """Return the production guard statement through its closing brace."""
    start = text.index("ngx_http_cache_turbo_normalized_args_variable(")
    body = text[start:]
    head = body.index(GUARD)
    if body.index(ALLOCATION) < head:
        raise ValueError("guard does not precede the token-array allocation")
    line_start = body.rindex("\n", 0, head) + 1
    indent = body[line_start:head]
    close = body.index("\n" + indent + "}\n", head)
    return body[head:close + len(indent) + 2].rstrip("\n")


def build_control(base: Path, name: str, guard: str,
                  flags: list[str]) -> Path:
    source = base / f"{name}.c"
    source.write_text(CONTROL.replace(GUARD_MARKER, guard))
    output = base / name
    subprocess.run(
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
         str(source), "-o", str(output)],
        check=True,
        capture_output=True,
        text=True,
    )
    return output


class NormalizedArgsAllocationBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory(prefix="normalized-args-bound-")
        cls.base = Path(cls.temp.name)
        cls.guard = production_guard(MODULE.read_text())
        cls.checked = build_control(cls.base, "checked", cls.guard, [])
        cls.mutant = build_control(
            cls.base, "mutant", cls.guard, ["-DBYPASS_GUARD"]
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def run_control(self, binary: Path, case: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(binary), case], capture_output=True, text=True, check=False
        )

    def test_guard_precedes_token_array_allocation(self) -> None:
        text = MODULE.read_text()
        body = text[text.index("ngx_http_cache_turbo_normalized_args_variable("):]
        self.assertIn(GUARD, body)
        self.assertLess(body.index(GUARD), body.index(ALLOCATION))

    def test_extracted_guard_is_the_rejection_branch(self) -> None:
        self.assertTrue(self.guard.startswith(GUARD + " {"), self.guard)
        self.assertTrue(self.guard.endswith("}"), self.guard)
        self.assertIn("return NGX_ERROR;", self.guard)

    def test_weakened_production_branch_is_observed_red(self) -> None:
        for name, guard in (
            ("returns-ok", self.guard.replace("return NGX_ERROR;", "return NGX_OK;")),
            ("no-return", self.guard.replace("return NGX_ERROR;", "")),
        ):
            with self.subTest(name):
                binary = build_control(self.base, name, guard, [])
                result = self.run_control(binary, "excess")
                self.assertEqual(result.returncode, 1)
                self.assertIn("token allocation guard bypassed", result.stderr)

    def test_positive_count(self) -> None:
        result = self.run_control(self.checked, "positive")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_largest_safe_32_bit_count(self) -> None:
        result = self.run_control(self.checked, "boundary")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_first_excess_32_bit_count_is_rejected(self) -> None:
        result = self.run_control(self.checked, "excess")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bypassed_guard_is_observed_red(self) -> None:
        result = self.run_control(self.mutant, "excess")
        self.assertEqual(result.returncode, 1)
        self.assertIn("token allocation guard bypassed", result.stderr)


if __name__ == "__main__":
    unittest.main()
