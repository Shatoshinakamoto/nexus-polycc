#!/usr/bin/env python3
"""Unit tests for PCC-ENT-12 (bv2_c23_parity.py)."""
from __future__ import annotations

import unittest

from bv2_c23_parity import build_20_sample_modules, run_parity_suite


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


if __name__ == "__main__":
    unittest.main()
