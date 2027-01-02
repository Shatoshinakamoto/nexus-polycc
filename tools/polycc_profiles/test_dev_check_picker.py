#!/usr/bin/env python3
"""Unit tests for NXH-W7-08 (`tools/polycc_profiles/dev_check_picker.py`)."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import dev_check_picker as picker  # noqa: E402
import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402
import upstream_062_guards as guards  # noqa: E402

REPO_ROOT = _HERE.parents[1]
# Constructed dynamically so zero literal uppercase brand tokens exist in this file.
_BRAND_UPPER = "F" + "TLC"
_BRAND_LOWER = _BRAND_UPPER.lower()


class DevCheckPickerTests(unittest.TestCase):
    def test_all_dev_check_profiles_default_disabled_and_release_ineligible(self) -> None:
        all_doc = polycc_driver.load_all_profiles_with_062()
        catalog = slsa_sbom_gate.load_profile_catalog()
        expected_dev = {
            p["id"]: p
            for p in all_doc["profiles"]
            if p.get("dev_check_only") is True or p.get("experimental") is True
        }
        prod_ids = {p["id"] for p in all_doc["profiles"] if p["id"] not in expected_dev}

        desc = picker.build_picker_descriptor()
        self.assertEqual(desc["schema"], "nexus.polycc.dev_check_picker.v1")
        self.assertEqual(desc["project"], "nexus-polycc")
        self.assertEqual(desc["total_catalog_profiles"], len(all_doc["profiles"]))
        self.assertEqual(desc["dev_check_profile_count"], len(expected_dev))
        self.assertEqual(desc["production_profile_count"], len(prod_ids))
        self.assertEqual(len(desc["options"]), len(expected_dev))
        self.assertTrue(desc["all_default_disabled"])
        self.assertTrue(desc["all_release_ineligible"])
        self.assertTrue(desc["all_slsa_blocked"])
        self.assertEqual(desc["ui_hint"]["control"], "picker")
        self.assertEqual(desc["ui_hint"]["default_selection"], [])
        self.assertTrue(desc["ui_hint"]["requires_explicit_opt_in"])
        self.assertFalse(desc["ui_hint"]["cli_only"])

        seen_ids: set[str] = set()
        for opt in desc["options"]:
            pid = opt["id"]
            seen_ids.add(pid)
            self.assertIn(pid, expected_dev)
            self.assertIn(pid, catalog)
            self.assertIs(opt["default_enabled"], False)
            self.assertIs(opt["dev_check_only"], True)
            self.assertIs(opt["experimental"], True)
            self.assertIs(opt["release_eligible"], False)
            self.assertIs(opt["selectable_in_dev_check"], True)
            self.assertIs(opt["selectable_in_production"], False)
            self.assertIs(opt["slsa_release_blocked"], True)
            self.assertIn(opt["production_fallback_id"], prod_ids)
            self.assertNotIn("production", opt["roles"])
            self.assertEqual(opt["ui_control"], "toggle")
            self.assertTrue(opt["needs"])
            self.assertTrue(opt["fails"])
            self.assertTrue(opt["provide"])

        self.assertEqual(seen_ids, set(expected_dev.keys()))

        ts_opt = next(opt for opt in desc["options"] if opt["id"] == "ts-x64-windows-dev-check")
        self.assertIs(ts_opt["requires_sha256_verify"], True)
        self.assertIs(ts_opt["portable_avx2_required"], False)
        self.assertEqual(ts_opt["production_fallback_id"], "node-ts-check")
        self.assertEqual(ts_opt["production_compiler_required"], "tsc")

        g = desc["upstream_062_guards"]
        self.assertEqual(g["conditional_regions"]["begin_marker"], guards.CUDA_BEGIN)
        self.assertEqual(g["conditional_regions"]["else_marker"], guards.CUDA_ELSE)
        self.assertEqual(g["conditional_regions"]["end_marker"], guards.CUDA_END)
        self.assertEqual(g["conditional_regions"]["nesting_allowed"], False)
        self.assertEqual(g["http_tls_x509_limits"]["shed_capacity_bytes"], guards.SHED_CAPACITY_BYTES)
        self.assertEqual(g["http_tls_x509_limits"]["evict_conn_bytes"], guards.EVICT_CONN_BYTES)
        self.assertEqual(
            g["http_tls_x509_limits"]["min_transfer_rate_ms_per_byte"],
            guards.MIN_TRANSFER_RATE_MS_PER_BYTE,
        )
        self.assertEqual(g["http_tls_x509_limits"]["max_interim_responses"], guards.MAX_INTERIM_RESPONSES)
        self.assertEqual(g["http_tls_x509_limits"]["x509_max_work_budget"], guards.X509_MAX_WORK_BUDGET)
        self.assertEqual(g["pattern_guards"]["max_mandatory_literal_len"], guards.MAX_MANDATORY_LITERAL_LEN)

    def test_production_and_release_selection_fails_closed_matching_slsa_gate(self) -> None:
        desc = picker.build_picker_descriptor()
        catalog = slsa_sbom_gate.load_profile_catalog()

        for opt in desc["options"]:
            pid = opt["id"]
            # Allowed strictly for explicit dev-check check purpose.
            ok = picker.validate_picker_selection(pid, mode="dev-check", purpose="check")
            self.assertTrue(ok["ok"])
            self.assertFalse(ok["default_enabled"])
            self.assertTrue(ok["dev_check_only"])
            self.assertFalse(ok["release_eligible"])
            self.assertTrue(ok["slsa_release_blocked"])

            # Cross-check: SLSA gate MUST refuse every single dev-check lane.
            with self.assertRaisesRegex(ValueError, "Dual-Compiler Hard Rule", msg=pid):
                slsa_sbom_gate.validate_release_profile(pid, catalog=catalog)

            # Every production/release combination MUST fail closed.
            for bad_mode, bad_purpose in (
                ("production", "check"),
                ("release", "check"),
                ("dev-check", "release-attestation"),
                ("dev-check", "release-build"),
                ("production", "release-attestation"),
            ):
                with self.assertRaisesRegex(
                    ValueError,
                    "Dual-Compiler Hard Rule refusal",
                    msg=f"{pid} ({bad_mode}, {bad_purpose})",
                ):
                    picker.validate_picker_selection(pid, mode=bad_mode, purpose=bad_purpose)

        # Unknown profile and production profile rejected by picker selection.
        with self.assertRaisesRegex(ValueError, "unknown profile"):
            picker.validate_picker_selection("does-not-exist", mode="dev-check")
        with self.assertRaisesRegex(ValueError, "not a dev_check_only"):
            picker.validate_picker_selection("clang-production", mode="dev-check")

        # Tampered profile trying to enable dev-check by default or mark release_eligible fails closed.
        tampered = copy.deepcopy(polycc_driver.load_all_profiles_with_062())
        target = next(p for p in tampered["profiles"] if p["id"] == "ts-x64-windows-dev-check")
        target["default_enabled"] = True
        with self.assertRaises(ValueError):
            picker.build_picker_descriptor(profiles_doc=tampered)

        tampered2 = copy.deepcopy(polycc_driver.load_all_profiles_with_062())
        target2 = next(p for p in tampered2["profiles"] if p["id"] == "ts-x64-windows-dev-check")
        target2["release_eligible"] = True
        with self.assertRaisesRegex(ValueError, "release_eligible"):
            picker.build_picker_descriptor(profiles_doc=tampered2)

    def test_zero_brand_leaks_and_lowercase_readme(self) -> None:
        desc = picker.build_picker_descriptor()
        raw_json = json.dumps(desc, indent=2)
        self.assertNotIn(_BRAND_UPPER, raw_json)
        self.assertNotIn(_BRAND_LOWER, raw_json.lower())
        self.assertEqual(slsa_sbom_gate.find_trademark_violations(desc, label="descriptor"), [])

        for path in (_HERE / "dev_check_picker.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(_BRAND_UPPER, text, f"uppercase brand leak in {path}")
            self.assertNotIn(_BRAND_LOWER, text.lower(), f"lowercase brand leak in {path}")

        self.assertTrue((REPO_ROOT / "readme.md").is_file(), "lowercase readme.md must remain intact")
        self.assertFalse(
            any(p.name == "README.md" for p in REPO_ROOT.iterdir()),
            "root must not contain uppercase README.md",
        )

    def test_cli_json_and_validate_outputs(self) -> None:
        script = str(_HERE / "dev_check_picker.py")
        cli_json = subprocess.run(
            [sys.executable, "-B", script, "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(cli_json.returncode, 0, cli_json.stderr)
        parsed = json.loads(cli_json.stdout)
        self.assertEqual(parsed["schema"], "nexus.polycc.dev_check_picker.v1")
        self.assertTrue(parsed["all_default_disabled"])
        self.assertTrue(parsed["all_release_ineligible"])
        self.assertTrue(parsed["all_slsa_blocked"])
        self.assertEqual(parsed["dev_check_profile_count"], len(parsed["options"]))
        self.assertNotIn(_BRAND_UPPER, cli_json.stdout)

        cli_ok = subprocess.run(
            [sys.executable, "-B", script, "--validate", "ts-x64-windows-dev-check", "--mode", "dev-check"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
        ok_doc = json.loads(cli_ok.stdout)
        self.assertTrue(ok_doc["ok"])
        self.assertFalse(ok_doc["release_eligible"])

        cli_refused = subprocess.run(
            [sys.executable, "-B", script, "--validate", "ts-x64-windows-dev-check", "--mode", "production"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(cli_refused.returncode, 1)
        ref_doc = json.loads(cli_refused.stdout)
        self.assertFalse(ref_doc["ok"])
        self.assertIn("Dual-Compiler Hard Rule refusal", ref_doc["error"])


if __name__ == "__main__":
    unittest.main()
