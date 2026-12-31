#!/usr/bin/env python3
"""Unit tests for nexus-polycc Phase 1 profile validator, compile_commands ingest, and SARIF 2.1.0 normalizer."""
from __future__ import annotations

import json
import unittest

from polycc_driver import (
    detect_host_compilers,
    ingest_compile_commands,
    load_profiles,
    normalize_sarif,
    validate_profiles,
)


class PolyccDriverTest(unittest.TestCase):
    def test_profiles_valid_and_dual_compiler_rule_enforced(self) -> None:
        doc = load_profiles()
        self.assertGreaterEqual(len(doc["profiles"]), 15)
        bad = json.loads(json.dumps(doc))
        for p in bad["profiles"]:
            if p["id"] == "polycc-fastcheck-c":
                p["default_enabled"] = True
        with self.assertRaises(ValueError):
            validate_profiles(bad)

        bad_brand = json.loads(json.dumps(doc))
        bad_brand["project"] = "ftlc-v2"
        with self.assertRaises(ValueError):
            validate_profiles(bad_brand)

    def test_compile_commands_ingest_and_injection_blocked(self) -> None:
        entries = [
            {"directory": "/work", "file": "src/main.c", "arguments": ["clang", "-std=c23", "-c", "src/main.c"]},
            {"directory": "/work", "file": "src/opt.c", "arguments": ["gcc", "-O3", "-DNDEBUG", "-c", "src/opt.c"]},
        ]
        res = ingest_compile_commands(entries, mode="dev-check")
        self.assertEqual(res[0]["selected_profile"], "polycc-fastcheck-c")
        self.assertTrue(res[0]["dev_check_only"])
        self.assertEqual(res[1]["selected_profile"], "gcc-production")
        self.assertFalse(res[1]["dev_check_only"])

        with self.assertRaises(ValueError):
            ingest_compile_commands([{"file": "../secret.c", "arguments": ["clang", "../secret.c"]}])
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"file": "a.c", "arguments": ["clang", "a.c; rm -rf /"]}])

    def test_sarif_normalization_and_brand_guard(self) -> None:
        raw = "\n".join([
            "src/kernel.c:42:9: warning: unused parameter 'ctx'",
            "src/mm.rs:108:5: error: cannot borrow `buf` as mutable",
            "C:\\src\\win.c:7: fatal error: missing header",
        ])
        sarif = normalize_sarif(raw)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        self.assertEqual([r["level"] for r in results], ["warning", "error", "error"])
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 42)
        self.assertEqual(results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "C:/src/win.c")
        with self.assertRaises(ValueError):
            normalize_sarif(raw, tool_name="FTLC")

    def test_detect_host_runs(self) -> None:
        doc = load_profiles()
        found = detect_host_compilers(doc)
        self.assertIn("python-production", found)
        self.assertIsNotNone(found["python-production"])


if __name__ == "__main__":
    unittest.main()
