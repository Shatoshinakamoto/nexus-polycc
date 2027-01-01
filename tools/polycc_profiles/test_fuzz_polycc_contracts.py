#!/usr/bin/env python3
"""Unit tests for PCC-ENT-14 (fuzz_polycc_contracts.py)."""
from __future__ import annotations

import unittest

from fuzz_polycc_contracts import CAPABILITY_CONTRACT, run_fuzz_suite


class TestFuzzPolyccContracts(unittest.TestCase):
    def test_5000_cases_fast_and_zero_unhandled(self) -> None:
        for key in ("needs", "fails", "provide"):
            self.assertIn(key, CAPABILITY_CONTRACT)
        res = run_fuzz_suite(iterations=5_000, seed=20270101)
        self.assertTrue(res["ok"], f"Fuzz failed: {res}")
        self.assertEqual(res["iterations"], 5_000)
        self.assertEqual(res["unhandled_exceptions"], 0)
        self.assertEqual(res["invariant_failures"], 0)
        self.assertLess(res["elapsed_ms"], 3000.0, f"Fuzz too slow: {res['elapsed_ms']} ms")
        self.assertIn("bv2_bridge", res["targets"])
        for target, count in res["targets"].items():
            self.assertEqual(count, 1_000, msg=target)


if __name__ == "__main__":
    unittest.main()
