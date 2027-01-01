#!/usr/bin/env python3
"""Unit tests for nexus-polycc Phase 1 profile validator, compile_commands ingest, and SARIF 2.1.0 normalizer."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from polycc_driver import (
    ALL_PROFILE_FILES,
    MAX_ARGV,
    MAX_ENTRIES,
    MAX_TOKEN_LEN,
    detect_host_compilers,
    ingest_compile_commands,
    load_all_profiles,
    load_profiles,
    normalize_sarif,
    validate_profiles,
)

DRIVER_SCRIPT = Path(__file__).resolve().parent / "polycc_driver.py"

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
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"file": "a.c", "arguments": ["cc", "-c", "a.c"]}], mode="production")
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"file": "a.c", "arguments": ["cc", "-O2", "-c", "a.c"]}], mode="dev-check")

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

    def test_directory_validation_and_cwe400_bounds(self) -> None:
        for ok_dir in ("", "/work", "C:\\work"):
            res = ingest_compile_commands([{"directory": ok_dir, "file": "src/main.c", "arguments": ["clang", "src/main.c"]}])
            self.assertEqual(res[0]["directory"], ok_dir)

        for bad_dir in ("../escape", "/work/../secret", "/work; rm -rf /", "/work\n", 123, None, ["/work"]):
            with self.assertRaises(ValueError, msg=f"bad directory={bad_dir!r}"):
                ingest_compile_commands([{"directory": bad_dir, "file": "src/main.c", "arguments": ["clang", "src/main.c"]}])

        # Boundary accepted for MAX_TOKEN_LEN and MAX_ARGV
        ok_tok = "A" * MAX_TOKEN_LEN
        res = ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ["clang", ok_tok]}])
        self.assertEqual(len(res[0]["argv"][1]), MAX_TOKEN_LEN)

        ok_argv = ["clang"] + ["-Wall"] * (MAX_ARGV - 1)
        res = ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ok_argv}])
        self.assertEqual(len(res[0]["argv"]), MAX_ARGV)

        # Exceeding CWE-400 bounds must fail closed with ValueError
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ["clang", "A" * (MAX_TOKEN_LEN + 1)]}])
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ["clang"] + ["-Wall"] * MAX_ARGV}])
        too_many_entries = [{"directory": "/work", "file": "src/main.c", "arguments": ["clang", "src/main.c"]}] * (MAX_ENTRIES + 1)
        with self.assertRaises(ValueError):
            ingest_compile_commands(too_many_entries)
        with self.assertRaises(ValueError):
            ingest_compile_commands("not_a_list")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ingest_compile_commands(["not_a_dict"])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": "clang src/main.c"}])

    def test_validate_all_profiles_cli_and_explicit_dev_check_only(self) -> None:
        base = load_profiles()
        exp_profiles = [p for p in base["profiles"] if p.get("experimental")]
        self.assertEqual(len(exp_profiles), 7)
        for p in exp_profiles:
            self.assertIs(p.get("dev_check_only"), True, msg=p["id"])
            self.assertEqual(p.get("roles"), ["dev-check"], msg=p["id"])

        merged = load_all_profiles()
        self.assertEqual(len(merged["profiles"]), 34)

        proc = subprocess.run(
            [sys.executable, "-B", str(DRIVER_SCRIPT), "validate-profiles", "--all-profiles"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload, {"ok": True, "files": len(ALL_PROFILE_FILES), "profiles": 34})


if __name__ == "__main__":
    unittest.main()
