#!/usr/bin/env python3
"""Unit tests for nexus-polycc Phase 3 in-process BV2-IR v1 bridge."""
from __future__ import annotations

import unittest

from bv2_bridge import check_bv2_ir_in_process


class Bv2BridgeTest(unittest.TestCase):
    def test_valid_ir_zero_diagnostics_and_release_mode_blocked(self) -> None:
        good = {
            "schema": "bloodv2.ir.v1",
            "module": "ok_mod",
            "functions": [{"name": "f", "needs": [], "fails": [], "params": [], "return_type": "i64", "body": {"kind": "int", "value": 1}}],
            "entry": {"function": "f", "args": []},
        }
        sarif_dev = check_bv2_ir_in_process(good, release_mode=False)
        self.assertEqual(sarif_dev["runs"][0]["results"], [])

        sarif_rel = check_bv2_ir_in_process(good, release_mode=True)
        self.assertEqual(len(sarif_rel["runs"][0]["results"]), 1)
        self.assertIn("rustc-production", sarif_rel["runs"][0]["results"][0]["message"]["text"])

    def test_rejects_bad_identifier_and_undeclared_needs(self) -> None:
        bad = {
            "schema": "bloodv2.ir.v1",
            "module": "evil;cmd",
            "functions": [{"name": "BadName", "needs": ["net.http"], "fails": [], "params": [], "return_type": "i64", "body": {"kind": "int", "value": 1}}],
            "entry": {"function": "BadName", "args": []},
        }
        res = check_bv2_ir_in_process(bad)["runs"][0]["results"]
        self.assertEqual(len(res), 3)


if __name__ == "__main__":
    unittest.main()
