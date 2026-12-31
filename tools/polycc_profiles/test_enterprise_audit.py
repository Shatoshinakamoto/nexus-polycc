#!/usr/bin/env python3
"""Unit tests for nexus-polycc enterprise auditor across all 34 compiler profiles."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from enterprise_audit import (
    DEFAULT_FUZZ_COUNT,
    DEFAULT_FUZZ_SEED,
    EXPECTED_TOTAL_PROFILES,
    audit_profiles,
    load_all_profiles,
    run_deterministic_fuzz,
    run_enterprise_audit,
    scan_brand_leaks,
)

SCRIPT_PATH = Path(__file__).resolve().parent / "enterprise_audit.py"
_BRAND_WORD = "f" + "tlc"


class EnterpriseAuditTest(unittest.TestCase):
    def test_all_34_profiles_pass_audit(self) -> None:
        docs = load_all_profiles()
        res = audit_profiles(docs, expected_total=EXPECTED_TOTAL_PROFILES)
        self.assertTrue(res["ok"], msg=res["errors"])
        self.assertEqual(res["total_profiles"], 34)
        self.assertEqual(
            res["per_file"],
            {
                "compiler-profiles-v1.json": 16,
                "os-gpu-profiles-v1.json": 8,
                "legacy-hdl-profiles-v1.json": 10,
            },
        )
        self.assertEqual(res["production_fallback_count"], 9)
        self.assertEqual(res["experimental_count"], 25)
        self.assertEqual(res["dev_check_only_explicit_count"], 18)
        self.assertEqual(len(res["dev_check_only_implied_ids"]), 7)
        self.assertEqual(res["duplicate_ids"], [])

    def test_detects_duplicate_id_across_files(self) -> None:
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[1][1]["profiles"][0]["id"] = docs[0][1]["profiles"][0]["id"]
        res = audit_profiles(docs, expected_total=None)
        self.assertFalse(res["ok"])
        self.assertIn("gcc-production", res["duplicate_ids"])

    def test_detects_empty_capability_contract(self) -> None:
        for key in ("needs", "fails", "provide"):
            docs = json.loads(json.dumps(load_all_profiles()))
            docs[2][1]["profiles"][0][key] = []
            res = audit_profiles(docs, expected_total=EXPECTED_TOTAL_PROFILES)
            self.assertFalse(res["ok"], msg=f"empty {key} should fail")
            self.assertTrue(any(key in e for e in res["errors"]), msg=res["errors"])

            docs2 = json.loads(json.dumps(load_all_profiles()))
            docs2[2][1]["profiles"][0][key] = ["   "]
            res2 = audit_profiles(docs2, expected_total=EXPECTED_TOTAL_PROFILES)
            self.assertFalse(res2["ok"], msg=f"whitespace {key} should fail")

    def test_detects_dual_compiler_rule_violations(self) -> None:
        # 1. experimental profile with default_enabled: true
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[1][1]["profiles"][0]["default_enabled"] = True
        self.assertFalse(audit_profiles(docs)["ok"])

        # 2. experimental profile with dev_check_only: false
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[1][1]["profiles"][0]["dev_check_only"] = False
        self.assertFalse(audit_profiles(docs)["ok"])

        # 3. experimental profile claiming production role
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[2][1]["profiles"][0]["roles"] = ["production", "dev-check"]
        self.assertFalse(audit_profiles(docs)["ok"])

        # 4. missing production_fallback_id
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[2][1]["profiles"][0]["production_fallback_id"] = "nonexistent-cc"
        self.assertFalse(audit_profiles(docs)["ok"])

        # 5. experimental production_fallback_id
        docs = json.loads(json.dumps(load_all_profiles()))
        docs[2][1]["profiles"][0]["production_fallback_id"] = "polycc-fastcheck-c"
        self.assertFalse(audit_profiles(docs)["ok"])

    def test_brand_leak_scanner_clean_and_catches_leaks(self) -> None:
        docs = load_all_profiles()
        clean = scan_brand_leaks(docs)
        self.assertTrue(clean["ok"], msg=clean["leaks"])
        self.assertEqual(clean["scanned_profiles"], 34)
        self.assertEqual(clean["scanned_tool_outputs"], 4)
        self.assertTrue(clean["negative_guard_ok"])

        mutated = json.loads(json.dumps(docs))
        mutated[1][1]["profiles"][0]["binary_names"].append(_BRAND_WORD.upper())
        dirty = scan_brand_leaks(mutated)
        self.assertFalse(dirty["ok"])
        self.assertTrue(dirty["leaks"])

        mutated_id = json.loads(json.dumps(docs))
        mutated_id[2][1]["profiles"][0]["id"] = f"{_BRAND_WORD}-bad"
        self.assertFalse(scan_brand_leaks(mutated_id)["ok"])

        mutated_proj = json.loads(json.dumps(docs))
        mutated_proj[0][1]["project"] = f"{_BRAND_WORD}-fork"
        self.assertFalse(scan_brand_leaks(mutated_proj)["ok"])

    def test_deterministic_fuzz_reproducible_and_blocks_all(self) -> None:
        r1 = run_deterministic_fuzz(seed=DEFAULT_FUZZ_SEED, count=DEFAULT_FUZZ_COUNT)
        r2 = run_deterministic_fuzz(seed=DEFAULT_FUZZ_SEED, count=DEFAULT_FUZZ_COUNT)
        self.assertTrue(r1["ok"], msg=r1)
        self.assertEqual(r1["total_cases"], DEFAULT_FUZZ_COUNT)
        self.assertGreaterEqual(r1["total_cases"], 100)
        self.assertEqual(r1["rejected_cases"], r1["total_cases"])
        self.assertEqual(r1["slipped_cases"], [])
        self.assertEqual(r1["unexpected_errors"], [])
        self.assertTrue(r1["benign_controls_ok"])
        self.assertEqual(r1["categories"], r2["categories"])
        self.assertEqual(r1["rejected_cases"], r2["rejected_cases"])
        self.assertIn("cwe22_traversal_argv", r1["categories"])
        self.assertIn("cwe78_shell_metachar_argv", r1["categories"])
        self.assertIn("cwe400_degenerate", r1["categories"])

    def test_maturity_honestly_reports_zero_production_certified(self) -> None:
        summary = run_enterprise_audit()
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["maturity"]["production_certified_profiles"], 0)
        self.assertEqual(summary["maturity"]["schema_validated_profiles"], 34)

    def test_cli_exits_zero_with_valid_json_summary(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertNotIn(_BRAND_WORD, proc.stdout.lower())
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["profiles"]["total_profiles"], 34)
        self.assertGreaterEqual(data["fuzz"]["rejected_cases"], 100)
        self.assertEqual(data["maturity"]["production_certified_profiles"], 0)


if __name__ == "__main__":
    unittest.main()
