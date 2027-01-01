#!/usr/bin/env python3
"""Unit tests for PCC-ENT-01 (compile_commands_replay.py)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from compile_commands_replay import (
    CAPABILITY_CONTRACT,
    PROFILE_NAMES,
    build_compile_commands_for_profile,
    run_differential_replay,
    validate_and_normalize_replay_entries,
)


class TestCompileCommandsReplay(unittest.TestCase):
    def test_capability_contract_and_four_profiles_present(self) -> None:
        for key in ("needs", "fails", "provide"):
            self.assertTrue(CAPABILITY_CONTRACT[key])
        self.assertEqual(
            set(PROFILE_NAMES),
            {"sqlite_amalgamated_c11", "curl_posix_winsock_c11", "zlib_c99", "linux_kbuild_freestanding"},
        )

    def test_differential_replay_four_profiles_zero_false_negatives(self) -> None:
        res = run_differential_replay()
        self.assertTrue(res["ok"], f"Replay failed: {res}")
        self.assertEqual(res["profiles_count"], 4)
        self.assertEqual(res["false_negatives"], 0)
        self.assertEqual(res["disagreements"], 0)
        self.assertEqual(res["sarif_invalid"], 0)
        by_name = {r["profile"]: r for r in res["reports"]}
        self.assertTrue(by_name["linux_kbuild_freestanding"]["freestanding"])
        for pname in PROFILE_NAMES:
            rep = by_name[pname]
            self.assertEqual(rep["dev_check_only_count"], 2)
            self.assertEqual(rep["production_count"], 2)
            if res["compilers"]:
                self.assertEqual(rep["status"], "pass", msg=f"{pname}: {rep}")
                for cc, cc_rep in rep["compilers"].items():
                    self.assertEqual(cc_rep["good"]["rc"], 0, msg=f"{pname}/{cc}")
                    self.assertNotEqual(cc_rep["bad"]["rc"], 0, msg=f"{pname}/{cc}")
                    self.assertGreaterEqual(cc_rep["bad"]["sarif_results"], 1, msg=f"{pname}/{cc}")
                    self.assertTrue(cc_rep["good"]["sarif_210_valid"])
                    self.assertTrue(cc_rep["bad"]["sarif_210_valid"])

    def test_dry_run_and_missing_compiler_graceful(self) -> None:
        dry = run_differential_replay(dry_run=True)
        self.assertTrue(dry["ok"])
        self.assertEqual(dry["verification_mode"], "dry_run")
        miss = run_differential_replay(compilers=[])
        self.assertTrue(miss["ok"])
        self.assertEqual(miss["verification_mode"], "skipped_missing_compiler")

    def test_rejects_unsafe_entries_and_unknown_profile(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_cc_bad_") as tmp:
            with self.assertRaises(ValueError):
                build_compile_commands_for_profile("nonexistent", Path(tmp))
        with self.assertRaises(ValueError):
            validate_and_normalize_replay_entries([
                {"directory": "/work", "file": "../escape.c", "arguments": ["clang", "-c", "../escape.c"]}
            ])
        with self.assertRaises(ValueError):
            validate_and_normalize_replay_entries([
                {"directory": "/work", "file": "a.c", "arguments": ["clang", "-c", "a.c;id"]}
            ])


if __name__ == "__main__":
    unittest.main()
