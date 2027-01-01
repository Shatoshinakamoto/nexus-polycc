#!/usr/bin/env python3
"""Unit tests for PCC-ENT-15 (brand_leak_gate.py)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import brand_leak_gate

_BRAND = "F" + "TLC"
SCRIPT_PATH = Path(__file__).resolve().parent / "brand_leak_gate.py"


class TestBrandLeakGate(unittest.TestCase):
    def test_repo_profiles_clean(self) -> None:
        self.assertEqual(brand_leak_gate.scan_profiles(), [])

    def test_detects_brand_leaks_and_allows_attribution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_brand_") as tmp:
            pdir = Path(tmp)
            doc = {
                "project": "nexus-polycc",
                "profiles": [
                    {
                        "id": f"{_BRAND.lower()}-bad",
                        "family": _BRAND,
                        "display_name": f"{_BRAND} Compiler",
                        "binary_names": [_BRAND.lower()],
                    },
                    {
                        "id": "ok-prof",
                        "family": "clang",
                        "display_name": f"Renamed fork of rysana-os/{_BRAND.lower()}",
                        "binary_names": ["clang"],
                    },
                ],
            }
            (pdir / "sample.json").write_text(json.dumps(doc), encoding="utf-8")
            with mock.patch.object(brand_leak_gate, "PROFILES_DIR", pdir):
                violations = brand_leak_gate.scan_profiles()
            self.assertEqual(len(violations), 4, msg=violations)

            doc_proj = {"project": _BRAND.lower(), "profiles": []}
            (pdir / "sample.json").write_text(json.dumps(doc_proj), encoding="utf-8")
            with mock.patch.object(brand_leak_gate, "PROFILES_DIR", pdir):
                p_violations = brand_leak_gate.scan_profiles()
            self.assertEqual(len(p_violations), 1, msg=p_violations)

    def test_cli_exits_zero(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT_PATH)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["gate"], "PCC-ENT-15-brand-leak")
        self.assertEqual(parsed["violations"], [])


if __name__ == "__main__":
    unittest.main()
