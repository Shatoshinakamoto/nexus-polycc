#!/usr/bin/env python3
"""Tests for PCC-ENT-07 offline SARIF 2.1.0 validator & top-K deduplicator."""
from __future__ import annotations

import unittest

from polycc_driver import normalize_sarif
from sarif_gate import dedupe_sarif_top_k, validate_sarif_210


class SarifGateTests(unittest.TestCase):
    def test_validates_and_dedupes_driver_output(self) -> None:
        raw = "\n".join(
            [
                "src\\a.c:10:5: error: undeclared identifier 'x'",
                "src/a.c:10:5: error: undeclared identifier 'x'",
                "src/b.c:20:1: warning: unused variable 'y'",
                "src/c.c:30:1: error: missing semicolon",
            ]
        )
        sarif = normalize_sarif(raw, tool_name="nexus-polycc")
        self.assertEqual(validate_sarif_210(sarif), [])
        sliced = dedupe_sarif_top_k(sarif, max_results=2)
        self.assertEqual(len(sliced["runs"][0]["results"]), 2)
        self.assertEqual(sliced["properties"]["dropped_duplicates"], 1)
        self.assertEqual(sliced["properties"]["truncated"], 1)

    def test_rejects_trademark_leak_traversal_and_bad_version(self) -> None:
        bad = {
            "version": "1.0.0",
            "$schema": "wrong",
            "runs": [
                {
                    "tool": {"driver": {"name": "ftlc"}},
                    "results": [
                        {
                            "level": "fatal",
                            "message": {"text": "boom"},
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": "../secret.c"}, "region": {"startLine": 0}}}
                            ],
                        }
                    ],
                }
            ],
        }
        errs = validate_sarif_210(bad)
        self.assertGreaterEqual(len(errs), 5)


if __name__ == "__main__":
    unittest.main()
