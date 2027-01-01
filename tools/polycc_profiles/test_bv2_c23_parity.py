#!/usr/bin/env python3
"""Unit tests for PCC-ENT-12 (bv2_c23_parity.py)."""
from __future__ import annotations

import unittest
from unittest import mock

import bv2_c23_parity
from bv2_c23_parity import (
    build_20_sample_modules,
    run_parity_suite,
    validate_c23_syntax_fallback,
)


class TestBv2C23Parity(unittest.TestCase):
    def test_20_samples_and_release_hard_block(self) -> None:
        samples = build_20_sample_modules()
        self.assertEqual(len(samples), 20)
        res = run_parity_suite()
        self.assertTrue(res["ok"], f"Parity suite failed: {res}")
        self.assertEqual(res["count"], 20)
        for item in res["results"]:
            self.assertEqual(item["dev_errors"], 0)
            self.assertTrue(item["release_blocked"])
            self.assertTrue(item["syntax_ok"])

    def test_embedded_c23_fallback_without_sibling_bv2emit(self) -> None:
        with mock.patch.object(bv2_c23_parity, "_try_import_bv2emit", return_value=None):
            res = run_parity_suite()
        self.assertTrue(res["ok"], f"Embedded fallback failed: {res}")
        self.assertEqual(res["generator"], "embedded_c23_fallback")
        self.assertEqual(res["count"], 20)
        for item in res["results"]:
            self.assertEqual(item["dev_errors"], 0)
            self.assertTrue(item["release_blocked"])
            self.assertTrue(item["syntax_ok"])

    def test_syntax_fallback_mode_when_no_compilers(self) -> None:
        res = run_parity_suite(compilers=[], use_embedded_fallback=True)
        self.assertTrue(res["ok"], f"Syntax fallback mode failed: {res}")
        self.assertEqual(res["verification_mode"], "structural_syntax_fallback")
        self.assertFalse(validate_c23_syntax_fallback("int main(void) { return 0;", freestanding=False))
        self.assertFalse(validate_c23_syntax_fallback("#include <stdio.h>\nint64_t *out_val; return 0;", freestanding=True))


if __name__ == "__main__":
    unittest.main()
