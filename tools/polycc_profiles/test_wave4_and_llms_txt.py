#!/usr/bin/env python3
"""Unit tests for Wave 4 500+/768-repo `nexus-polycc` profile resolver & `polycc-llms.txt` (`PCC-ENT-17..19`)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import corpus_wave4_500plus_roundtrip as w4  # noqa: E402
import polycc_driver  # noqa: E402
import polycc_llms_txt  # noqa: E402


class TestWave4AndLlmsTxt(unittest.TestCase):
    def test_resolve_profile_for_all_20_families(self) -> None:
        doc = polycc_driver.load_all_profiles()
        by_id = {p["id"]: p for p in doc["profiles"]}
        for fam in (
            "c", "embedded_c", "cpp", "rust", "go", "dotnet", "jvm", "js_ts", "python",
            "zig", "hdl", "vhdl", "fortran", "cobol", "ada", "pascal", "asm", "wasm",
            "gpu_shader", "gdscript", "polyglot_c_abi",
        ):
            r_dev = polycc_driver.resolve_profile_for_family(fam, mode="dev-check", profiles_doc=doc)
            r_prod = polycc_driver.resolve_profile_for_family(fam, mode="production", profiles_doc=doc)
            self.assertIn(r_dev["selected_profile_id"], by_id)
            self.assertIn(r_prod["selected_profile_id"], by_id)
            # Dual-Compiler Hard Rule: production mode must never resolve an experimental profile.
            self.assertFalse(by_id[r_prod["selected_profile_id"]].get("experimental", False), fam)
            self.assertFalse(by_id[r_prod["production_fallback_id"]].get("experimental", False), fam)

    def test_llms_txt_under_2kib_and_no_brand_leak(self) -> None:
        txt = polycc_llms_txt.generate_llms_txt()
        self.assertLess(len(txt.encode("utf-8")), 2048)
        self.assertIn("needs=", txt)
        self.assertIn("Dual-Compiler", txt)
        self.assertNotIn("ftlc", txt.lower())

    def test_security_flag_audit(self) -> None:
        ok = polycc_llms_txt.audit_security_flags(["clang", "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-Wformat-security", "-c", "a.c"])
        self.assertTrue(ok["ok"])
        bad = polycc_llms_txt.audit_security_flags(["clang", "-O2", "-c", "../escape.c"])
        self.assertFalse(bad["ok"])
        self.assertTrue(bad["missing_flags"])
        self.assertIn("../escape.c", bad["unsafe_tokens"])

    def test_wave4_host_templates_carry_v2_symbols(self) -> None:
        for fam, tmpl in w4.NATIVE_V2_TEMPLATE.items():
            self.assertTrue("nexus_feature_delta_v2" in tmpl or "NEXUS-FEATURE-DELTA-V2" in tmpl, fam)
            self.assertTrue("compute_quota" in tmpl or "MAIN-PARA" in tmpl, fam)


if __name__ == "__main__":
    unittest.main()
