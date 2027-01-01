#!/usr/bin/env python3
"""Tests for Route C Phase 1 bv2-to-polycc-c23-v1 contract."""
from __future__ import annotations

import unittest

from route_c_contract import check_c23_lowering_allowed, load_route_c_contract


class RouteCBridgeContractTests(unittest.TestCase):
    def test_contract_encodes_conservative_defaults(self) -> None:
        cfg = load_route_c_contract()
        self.assertFalse(cfg["default_enabled"])
        self.assertTrue(cfg["dev_check_only"])
        self.assertTrue(cfg["release_blocked"])
        self.assertFalse(cfg["windows_ts_checker_policy"]["ftl_ts_windows_binary_available"])

    def test_allows_pure_opt_in_dev_check_and_blocks_release_or_default(self) -> None:
        ir = {
            "schema": "bloodv2.ir.v1",
            "module": "math_leaf",
            "functions": [
                {
                    "name": "double_add",
                    "needs": [],
                    "body": {
                        "kind": "add",
                        "left": {"kind": "var", "name": "x"},
                        "right": {"kind": "int", "value": 2},
                    },
                }
            ],
        }
        self.assertEqual(check_c23_lowering_allowed(ir, opt_in=True, release_mode=False), [])
        self.assertTrue(any("opt_in" in e for e in check_c23_lowering_allowed(ir, opt_in=False)))
        self.assertTrue(any("dev_check_only" in e for e in check_c23_lowering_allowed(ir, opt_in=True, release_mode=True)))

    def test_rejects_needs_unsafe_ident_and_bad_expr(self) -> None:
        bad = {
            "schema": "bloodv2.ir.v1",
            "module": "bad\nmod",
            "functions": [
                {
                    "name": "io_fn",
                    "needs": ["fs.rw"],
                    "body": {"kind": "inline_asm", "code": "nop"},
                }
            ],
        }
        errs = check_c23_lowering_allowed(bad, opt_in=True, release_mode=False)
        self.assertGreaterEqual(len(errs), 3)


if __name__ == "__main__":
    unittest.main()
