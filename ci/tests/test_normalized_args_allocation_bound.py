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
CONTROL = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TOK_SIZE_32 8u

static int
token_bytes(uint32_t n, uint32_t *bytes)
{
#ifndef BYPASS_GUARD
    if (n > UINT32_MAX / TOK_SIZE_32) {
        return -1;
    }
#endif

    *bytes = n * TOK_SIZE_32;
    return 0;
}

int
main(int argc, char **argv)
{
    uint32_t  bytes = UINT32_C(0xa5a5a5a5);
    uint32_t  limit = UINT32_MAX / TOK_SIZE_32;
    int       rc;

    if (argc != 2) {
        return 64;
    }

    if (strcmp(argv[1], "positive") == 0) {
        rc = token_bytes(64, &bytes);
        return rc == 0 && bytes == 512 ? 0 : 1;
    }

    if (strcmp(argv[1], "boundary") == 0) {
        rc = token_bytes(limit, &bytes);
        return rc == 0 && bytes == limit * TOK_SIZE_32 ? 0 : 1;
    }

    if (strcmp(argv[1], "excess") == 0) {
        rc = token_bytes(limit + 1, &bytes);
        if (rc == -1 && bytes == UINT32_C(0xa5a5a5a5)) {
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


class NormalizedArgsAllocationBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory(prefix="normalized-args-bound-")
        cls.base = Path(cls.temp.name)
        source = cls.base / "control.c"
        source.write_text(CONTROL)
        cls.checked = cls.base / "checked"
        cls.mutant = cls.base / "mutant"
        for output, flags in ((cls.checked, []), (cls.mutant, ["-DBYPASS_GUARD"])):
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                 str(source), "-o", str(output)],
                check=True,
                capture_output=True,
                text=True,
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
        start = text.index("ngx_http_cache_turbo_normalized_args_variable(")
        body = text[start:]
        guard = "if (n > NGX_MAX_SIZE_T_VALUE / sizeof(ngx_str_t))"
        allocation = "toks = ngx_palloc(r->pool, n * sizeof(ngx_str_t));"
        self.assertIn(guard, body)
        self.assertLess(body.index(guard), body.index(allocation))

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
