#!/usr/bin/env python3
"""Unit tests for nexus-polycc Phase 1 profile validator, compile_commands ingest, and SARIF 2.1.0 normalizer."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from polycc_driver import (
    detect_host_compilers,
    ingest_compile_commands,
    load_profiles,
    normalize_sarif,
    validate_profiles,
)

OS_GPU_PROFILES = Path(__file__).resolve().parents[2] / "profiles" / "os-gpu-profiles-v1.json"
LEGACY_HDL_PROFILES = Path(__file__).resolve().parents[2] / "profiles" / "legacy-hdl-profiles-v1.json"
EXPECTED_OS_GPU_IDS = {
    "os-kernel-freestanding",
    "ue5-hlsl-shader",
    "godot-gdscript",
    "webgpu-wgsl",
    "rocm-hip-tilelang",
    "cuda-nvcc-ptx",
    "asic-verilator-sv",
    "formal-compcert-c",
}
EXPECTED_LEGACY_HDL_IDS = {
    "gfortran-hpc",
    "gnucobol-legacy",
    "gnat-ada-spark",
    "fpc-pascal",
    "ghdl-vhdl",
    "iverilog-sim",
    "sdcc-embedded",
    "nasm-x86_64",
    "wasm-emscripten",
    "cosmocc-ape",
}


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
        for bad_arg in ("-I../include", "-o..\\pwn.o", "--sysroot=../root", "/Fo..\\pwn.obj", "C:..\\secret.c"):
            with self.assertRaises(ValueError, msg=bad_arg):
                ingest_compile_commands([{"file": "a.c", "arguments": ["clang", bad_arg, "a.c"]}])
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

    def test_os_gpu_profiles_invariants(self) -> None:
        raw = OS_GPU_PROFILES.read_text(encoding="utf-8")
        self.assertNotIn("ftlc", raw.lower())
        os_gpu = json.loads(raw)
        self.assertEqual(os_gpu["schema"], "nexus.polycc.profiles.v1")
        self.assertEqual(os_gpu["project"], "nexus-polycc")
        ids = {p["id"] for p in os_gpu["profiles"]}
        self.assertEqual(ids, EXPECTED_OS_GPU_IDS)
        base = load_profiles()
        base_by_id = {p["id"]: p for p in base["profiles"]}
        for p in os_gpu["profiles"]:
            self.assertIs(p.get("experimental"), True, msg=p["id"])
            self.assertIs(p.get("default_enabled"), False, msg=p["id"])
            self.assertIs(p.get("dev_check_only"), True, msg=p["id"])
            self.assertNotIn("production", p.get("roles", []), msg=p["id"])
            for key in ("needs", "fails", "provide"):
                self.assertIsInstance(p.get(key), list, msg=f"{p['id']}.{key}")
                self.assertTrue(p[key], msg=f"{p['id']}.{key} must be non-empty")
            fb = p.get("production_fallback_id")
            self.assertIn(fb, base_by_id, msg=f"{p['id']} fallback {fb!r} missing")
            self.assertFalse(base_by_id[fb].get("experimental"), msg=f"{p['id']} fallback {fb!r} experimental")
        combined = {
            "schema": base["schema"],
            "project": base["project"],
            "profiles": base["profiles"] + os_gpu["profiles"],
        }
        validate_profiles(combined)

    def test_legacy_hdl_profiles_invariants(self) -> None:
        raw = LEGACY_HDL_PROFILES.read_text(encoding="utf-8")
        self.assertNotIn("ftlc", raw.lower())
        legacy_hdl = json.loads(raw)
        self.assertEqual(legacy_hdl["schema"], "nexus.polycc.profiles.v1")
        self.assertEqual(legacy_hdl["project"], "nexus-polycc")
        ids = {p["id"] for p in legacy_hdl["profiles"]}
        self.assertEqual(ids, EXPECTED_LEGACY_HDL_IDS)
        base = load_profiles()
        os_gpu = json.loads(OS_GPU_PROFILES.read_text(encoding="utf-8"))
        base_by_id = {p["id"]: p for p in base["profiles"]}
        for p in legacy_hdl["profiles"]:
            self.assertIs(p.get("experimental"), True, msg=p["id"])
            self.assertIs(p.get("default_enabled"), False, msg=p["id"])
            self.assertIs(p.get("dev_check_only"), True, msg=p["id"])
            self.assertNotIn("production", p.get("roles", []), msg=p["id"])
            for key in ("needs", "fails", "provide"):
                self.assertIsInstance(p.get(key), list, msg=f"{p['id']}.{key}")
                self.assertTrue(p[key], msg=f"{p['id']}.{key} must be non-empty")
            fb = p.get("production_fallback_id")
            self.assertIn(fb, base_by_id, msg=f"{p['id']} fallback {fb!r} missing")
            self.assertFalse(base_by_id[fb].get("experimental"), msg=f"{p['id']} fallback {fb!r} experimental")
        combined = {
            "schema": base["schema"],
            "project": base["project"],
            "profiles": base["profiles"] + os_gpu["profiles"] + legacy_hdl["profiles"],
        }
        validate_profiles(combined)


if __name__ == "__main__":
    unittest.main()
