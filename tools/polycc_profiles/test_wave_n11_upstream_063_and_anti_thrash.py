#!/usr/bin/env python3
"""Unit & CLI integration tests for Wave N11:
`wave_n11_upstream_063_and_anti_thrash.py` and `polycc_driver.py` CLI wiring.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import slsa_sbom_gate  # noqa: E402
import wave_n11_upstream_063_and_anti_thrash as n11  # noqa: E402

DRIVER_SCRIPT = _HERE / "polycc_driver.py"
_BRAND_UPPER = "F" + "TLC"
_BRAND_LOWER = _BRAND_UPPER.lower()


class TestWaveN11Upstream063Ledger(unittest.TestCase):
    def test_ledger_metadata_capabilities_and_slsa_blocks(self) -> None:
        l1 = n11.build_upstream_063_ledger()
        l2 = n11.build_upstream_063_ledger()
        self.assertTrue(l1["ok"])
        self.assertEqual(l1["ledger_sha256"], l2["ledger_sha256"])
        self.assertEqual(l1["upstream_version"], "0.6.3")
        self.assertEqual(l1["upstream_commit"], "3a914e2e60a86c6627d2d1d6909faa0cd95097d5")
        self.assertEqual(l1["upstream_prev_commit"], "af021ce8d042")
        self.assertEqual(l1["upstream_date"], "2027-01-02")
        self.assertEqual(l1["provenance"]["license"], "MIT + runtime-exception")
        self.assertEqual(l1["provenance"]["license_spdx"], "MIT WITH runtime-exception")
        self.assertIs(l1["dev_check_only"], True)
        self.assertIs(l1["release_allowed"], False)
        self.assertIs(l1["default_enabled"], False)

        caps = {c["id"]: c for c in l1["capabilities"]}
        self.assertIn("elementary-float-math-1.3x", caps)
        self.assertEqual(caps["elementary-float-math-1.3x"]["functions"], ["sin", "exp", "log", "pow"])
        self.assertEqual(caps["elementary-float-math-1.3x"]["reported_speedup"], "1.3x")
        self.assertEqual(caps["linux-dns-getaddrinfo-gethostbyname"]["symbols"], ["getaddrinfo", "gethostbyname"])
        self.assertIn("chunked-tls-responses", caps)
        self.assertEqual(caps["ts-long-line-and-nested-try-finally"]["upstream_prs"], ["#2436", "#2441"])
        for cap in caps.values():
            self.assertIs(cap["dev_check_only"], True)
            self.assertIs(cap["release_allowed"], False)
            self.assertIs(cap["default_enabled"], False)

        iso = l1["slsa_isolation"]
        self.assertEqual(iso["total_profiles"], 37)
        self.assertEqual(iso["dev_check_only_count"], 28)
        self.assertEqual(iso["slsa_blocked_count"], 28)
        self.assertTrue(iso["all_blocked"])

        self.assertEqual(slsa_sbom_gate.find_trademark_violations(l1, label="ledger"), [])

    def test_release_block_refuses_production_and_tampered_entries(self) -> None:
        ledger = n11.build_upstream_063_ledger()
        n11.enforce_063_release_block(ledger, mode="dev-check")
        with self.assertRaisesRegex(ValueError, "refused for mode='production'"):
            n11.enforce_063_release_block(ledger, mode="production")
        with self.assertRaisesRegex(ValueError, "refused for mode='release'"):
            n11.enforce_063_release_block(ledger, mode="release")
        with self.assertRaisesRegex(ValueError, "dev_check_only"):
            n11.enforce_063_release_block({"dev_check_only": False, "release_allowed": False}, mode="dev-check")
        with self.assertRaisesRegex(ValueError, "release_allowed=False"):
            n11.enforce_063_release_block({"dev_check_only": True, "release_allowed": True}, mode="dev-check")

    def test_cli_upstream_063_ledger_zero_brand_leaks(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "--upstream-063-ledger"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertNotIn(_BRAND_UPPER, proc.stdout)
        self.assertNotIn(_BRAND_LOWER, proc.stdout.lower())
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["upstream_commit"], "3a914e2e60a86c6627d2d1d6909faa0cd95097d5")
        self.assertEqual(parsed["slsa_isolation"]["dev_check_only_count"], 28)
        self.assertEqual(parsed["slsa_isolation"]["slsa_blocked_count"], 28)


class TestWaveN11AntiThrashAuditor(unittest.TestCase):
    def test_python_static_detects_thrash_and_blockwise_decompress(self) -> None:
        bad_py = (
            "def run_layers(model, weights):\n"
            "    for layer in model.layers:\n"
            "        data = blockwise_decompress(weights[layer])\n"
            "        torch.cuda.empty_cache()\n"
            "        gc.collect()\n"
            "        cudaDeviceSynchronize()\n"
        )
        res = n11.audit_anti_thrash_source(bad_py, language="python")
        self.assertFalse(res["ok"])
        self.assertEqual(res["item"], "NXH-W12-04")
        self.assertEqual(res["critical_count"], 4)
        self.assertEqual(res["layer_loops_seen"], 1)
        by_sym = {f["symbol"]: f for f in res["findings"]}
        self.assertEqual(by_sym["empty_cache"]["penalty_band"], "16x")
        self.assertEqual(by_sym["gc.collect"]["penalty_band"], "16x")
        self.assertEqual(by_sym["cudaDeviceSynchronize"]["penalty_band"], "16x")
        self.assertEqual(by_sym["blockwise_decompress"]["penalty_band"], "3.8x-8x")
        joined_recs = " ".join(res["recommendations"]).lower()
        self.assertIn("arena/slab pools", joined_recs)
        self.assertIn("ram-fit streaming bypass", joined_recs)

    def test_python_clean_and_comment_string_immunity(self) -> None:
        clean_py = (
            "def run_layers(model, arena):\n"
            "    for layer in model.layers:\n"
            "        # Never call torch.cuda.empty_cache() or blockwise_decompress() here\n"
            "        note = 'gc.collect() cudaDeviceSynchronize()'\n"
            "        arena.step(layer)\n"
            "    torch.cuda.empty_cache()\n"
            "    gc.collect()\n"
        )
        res = n11.audit_anti_thrash_source(clean_py, language="python")
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["critical_count"], 0)
        self.assertEqual(res["findings"], [])

    def test_c_cuda_brace_static_detection_and_clean(self) -> None:
        bad_c = (
            "void step(int num_layers) {\n"
            "    for (int i = 0; i < num_layers; i++) {\n"
            "        zstd_decompress(src, dst);\n"
            "        cudaDeviceSynchronize();\n"
            "    }\n"
            "}\n"
        )
        res = n11.audit_anti_thrash_source(bad_c, language="brace")
        self.assertFalse(res["ok"])
        self.assertEqual(res["critical_count"], 2)
        rules = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(
            rules,
            {"per_layer_cache_flush_thrash", "runtime_blockwise_decompression_in_stream"},
        )

        clean_c = (
            "void step(int num_layers) {\n"
            "    for (int i = 0; i < num_layers; i++) {\n"
            "        run_arena_kernel(i);\n"
            "    }\n"
            "    for (int j = 0; j < num_layers; j++) run_arena_kernel(j);\n"
            "    cudaDeviceSynchronize();\n"
            "}\n"
        )
        clean_res = n11.audit_anti_thrash_source(clean_c, language="brace")
        self.assertTrue(clean_res["ok"], msg=clean_res)
        self.assertEqual(clean_res["critical_count"], 0)

    def test_trace_json_and_ram_fit_bypass(self) -> None:
        payload = {
            "model_bytes": 4_000_000_000,
            "available_ram_bytes": 16_000_000_000,
            "events": [
                {"layer": 0, "op": "empty_cache"},
                {"layer": 1, "op": "blockwise_decompress"},
                {"op": "gc.collect"},  # outside layer loop -> ignored
            ],
        }
        res = n11.audit_anti_thrash_payload(payload)
        self.assertFalse(res["ok"])
        self.assertEqual(res["critical_count"], 2)
        self.assertTrue(res["ram_fit_bypass_eligible"])
        self.assertTrue(any("model_bytes <= available_ram_bytes" in r for r in res["recommendations"]))

        clean_payload = {
            "model_bytes": 4_000_000_000,
            "available_ram_bytes": 16_000_000_000,
            "events": [{"layer": 0, "op": "arena_forward"}, {"op": "empty_cache"}],
        }
        clean_res = n11.audit_anti_thrash_payload(clean_payload)
        self.assertTrue(clean_res["ok"], msg=clean_res)
        self.assertEqual(clean_res["critical_count"], 0)

    def test_rejects_malformed_oversized_deep_and_symlink_inputs(self) -> None:
        with self.assertRaisesRegex(ValueError, "CWE-400"):
            n11.audit_anti_thrash_source("x" * (n11.MAX_INPUT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "MAX_LINE_LEN"):
            n11.audit_anti_thrash_source("a" * (n11.MAX_LINE_LEN + 1))
        with self.assertRaisesRegex(ValueError, "MAX_LINES"):
            n11.audit_anti_thrash_source("x = 1\n" * (n11.MAX_LINES + 1))
        with self.assertRaisesRegex(ValueError, "malformed inline JSON"):
            n11.audit_anti_thrash_input("{not valid json")
        with self.assertRaisesRegex(ValueError, "must be an object"):
            n11.audit_anti_thrash_input("[1, 2, 3]")
        with self.assertRaisesRegex(ValueError, "NUL byte"):
            n11.audit_anti_thrash_input("bad\x00path.py")
        with self.assertRaisesRegex(ValueError, "CWE-400"):
            n11.audit_anti_thrash_input('{"source": "' + ("a" * (n11.MAX_INPUT_BYTES + 10)) + '"}')
        with self.assertRaisesRegex(ValueError, "MAX_TRACE_EVENTS"):
            n11.audit_anti_thrash_payload({"events": [{"layer": 0, "op": "ok"}] * (n11.MAX_TRACE_EVENTS + 1)})
        with self.assertRaisesRegex(ValueError, "non-negative integer"):
            n11.audit_anti_thrash_payload({"model_bytes": True, "available_ram_bytes": 1, "events": []})
        deep_json = ("{" + '"a":') * 40 + "1" + "}" * 40
        with self.assertRaisesRegex(ValueError, "malformed inline JSON"):
            n11.audit_anti_thrash_input(deep_json)

        with tempfile.TemporaryDirectory(prefix="polycc_n11_") as tmp:
            ok_file = Path(tmp) / "ok.py"
            ok_file.write_text("x = 1\n", encoding="utf-8")
            fake_sym = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch("slsa_sbom_gate.os.lstat", return_value=fake_sym):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    n11.audit_anti_thrash_input(str(ok_file))

            huge_file = Path(tmp) / "huge.py"
            huge_file.write_bytes(b"a" * (n11.MAX_INPUT_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "CWE-400"):
                n11.audit_anti_thrash_input(str(huge_file))

    def test_cli_audit_anti_thrash_inline_file_and_error_cases(self) -> None:
        bad_inline = json.dumps(
            {
                "events": [
                    {"layer": 0, "op": "empty_cache"},
                    {"layer": 0, "op": "gc.collect"},
                    {"layer": 0, "op": "lz4_decompress"},
                ]
            }
        )
        p_bad = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "--audit-anti-thrash", bad_inline],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(p_bad.returncode, 1, msg=p_bad.stderr or p_bad.stdout)
        bad_doc = json.loads(p_bad.stdout)
        self.assertFalse(bad_doc["ok"])
        self.assertEqual(bad_doc["critical_count"], 3)

        clean_inline = json.dumps({"events": [{"layer": 0, "op": "arena_step"}]})
        p_ok = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "--audit-anti-thrash", clean_inline],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr or p_ok.stdout)
        ok_doc = json.loads(p_ok.stdout)
        self.assertTrue(ok_doc["ok"])
        self.assertEqual(ok_doc["critical_count"], 0)

        with tempfile.TemporaryDirectory(prefix="polycc_n11_cli_") as tmp:
            bad_file = Path(tmp) / "thrash.py"
            bad_file.write_text(
                "for layer in model.layers:\n    torch.cuda.empty_cache()\n",
                encoding="utf-8",
            )
            p_file = subprocess.run(
                [sys.executable, "-B", str(DRIVER_SCRIPT), "--audit-anti-thrash", str(bad_file)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(p_file.returncode, 1, msg=p_file.stderr or p_file.stdout)
            fdoc = json.loads(p_file.stdout)
            self.assertFalse(fdoc["ok"])
            self.assertEqual(fdoc["findings"][0]["symbol"], "empty_cache")

        p_err = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "--audit-anti-thrash", "{broken"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(p_err.returncode, 2, msg=p_err.stderr or p_err.stdout)
        self.assertFalse(json.loads(p_err.stdout)["ok"])

        p_conflict = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "--upstream-063-ledger", "detect-host"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertNotEqual(p_conflict.returncode, 0)

        p_none = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertNotEqual(p_none.returncode, 0)

    def test_zero_brand_strings_in_wave_n11_files(self) -> None:
        for path in (_HERE / "wave_n11_upstream_063_and_anti_thrash.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(_BRAND_UPPER, text, msg=str(path))
            self.assertNotIn(_BRAND_LOWER, text.lower(), msg=str(path))


if __name__ == "__main__":
    unittest.main()
