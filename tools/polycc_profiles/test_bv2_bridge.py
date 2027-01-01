#!/usr/bin/env python3
"""Unit tests for nexus-polycc Phase 3 in-process BV2-IR v1 bridge."""
from __future__ import annotations

import unittest

from bv2_bridge import IDENT_RE, check_bv2_ir_in_process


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

    def test_trailing_newline_rejected_cwe93(self) -> None:
        for bad in ("abc\n", "abc\r", "abc\r\n"):
            self.assertIsNone(IDENT_RE.match(bad), msg=f"IDENT_RE.match accepted {bad!r}")
            self.assertIsNone(IDENT_RE.fullmatch(bad), msg=f"IDENT_RE.fullmatch accepted {bad!r}")
        bad_nl = {
            "schema": "bloodv2.ir.v1",
            "module": "abc\n",
            "functions": [{"name": "fn_ok\n", "needs": [], "fails": [], "params": [], "return_type": "i64", "body": {"kind": "int", "value": 1}}],
            "entry": {"function": "fn_ok\n", "args": []},
        }
        res = check_bv2_ir_in_process(bad_nl)["runs"][0]["results"]
        self.assertEqual(len(res), 2)
        self.assertTrue(all("invalid" in r["message"]["text"] for r in res))

    def test_handles_non_dict_doc_and_function_entries(self) -> None:
        non_dict_doc = check_bv2_ir_in_process("not-a-dict", release_mode=True)  # type: ignore[arg-type]
        self.assertEqual(non_dict_doc["version"], "2.1.0")
        msgs = [r["message"]["text"] for r in non_dict_doc["runs"][0]["results"]]
        self.assertTrue(any("object" in m for m in msgs))
        self.assertTrue(any("rustc-production" in m for m in msgs))

        non_dict_fn = check_bv2_ir_in_process({
            "schema": "bloodv2.ir.v1",
            "module": "ok_mod",
            "functions": ["bad_entry", None],
        })
        fn_msgs = [r["message"]["text"] for r in non_dict_fn["runs"][0]["results"]]
        self.assertEqual(len(fn_msgs), 2)
        self.assertTrue(all("function entry must be an object" in m for m in fn_msgs))


if __name__ == "__main__":
    unittest.main()
