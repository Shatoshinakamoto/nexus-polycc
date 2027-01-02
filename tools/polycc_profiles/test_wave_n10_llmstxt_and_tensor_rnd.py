#!/usr/bin/env python3
"""Unit tests for Wave N10 (`NXH-W8-11`, `NXH-W9-08`):
`tools/polycc_profiles/wave_n10_llmstxt_and_tensor_rnd.py`.

Note: `nexus-polycc` has no top-level `tests/` directory; all unit test suites live
under `tools/polycc_profiles/test_*.py` per `.github/workflows/linux-corpus-replay.yml`.
"""
from __future__ import annotations

import copy
import json
import os
import random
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

import dev_check_picker  # noqa: E402
import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402
import wave_n10_llmstxt_and_tensor_rnd as n10  # noqa: E402

REPO_ROOT = _HERE.parents[1]
_BRAND_UPPER = "F" + "TLC"
_BRAND_LOWER = _BRAND_UPPER.lower()


def _basis_matrix(n: int, r: int, c: int) -> list[list[int]]:
    return [[1 if (i == r and j == c) else 0 for j in range(n)] for i in range(n)]


class _Block2x2:
    """Minimal noncommutative 2x2 integer ring element for bilinear identity tests."""

    def __init__(self, m: list[list[int]]) -> None:
        self.m = m

    def __add__(self, other: _Block2x2) -> _Block2x2:
        return _Block2x2(
            [[self.m[i][j] + other.m[i][j] for j in range(2)] for i in range(2)]
        )

    def __sub__(self, other: _Block2x2) -> _Block2x2:
        return _Block2x2(
            [[self.m[i][j] - other.m[i][j] for j in range(2)] for i in range(2)]
        )

    def __mul__(self, other: _Block2x2) -> _Block2x2:
        return _Block2x2(n10.matmul_2x2_naive(self.m, other.m))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Block2x2) and self.m == other.m


class TestWaveN10LlmsTxtAndSlsaIsolation(unittest.TestCase):
    def test_emit_and_validate_pack_llms_txt(self) -> None:
        sheet = n10.emit_pack_llms_txt(
            "sample-pack",
            role="Compact test capability sheet.",
            needs=["fs.read"],
            fails=["invalid_input", "oversize"],
            provide=["sample.pack.v1"],
            notes=["Zero shell execution (CCR-6)."],
        )
        self.assertLess(len(sheet.encode("utf-8")), 2048)
        self.assertEqual(n10.validate_pack_llms_txt(sheet), [])
        self.assertIn("- needs=[fs.read]", sheet)
        self.assertIn("- fails=[invalid_input,oversize]", sheet)
        self.assertIn("- provide=[sample.pack.v1]", sheet)
        self.assertIn("default_enabled: false", sheet)

        # Strict < 2048 UTF-8 bytes boundary.
        base = "needs=[fs.read] fails=[err] provide=[ok] "
        pad_2047 = base + ("x" * (2047 - len(base.encode("utf-8"))))
        self.assertEqual(len(pad_2047.encode("utf-8")), 2047)
        self.assertEqual(n10.validate_pack_llms_txt(pad_2047), [])

        pad_2048 = pad_2047 + "x"
        self.assertEqual(len(pad_2048.encode("utf-8")), 2048)
        self.assertTrue(any("strictly under 2048" in e for e in n10.validate_pack_llms_txt(pad_2048)))

        # Multi-byte UTF-8 check: fewer than 2048 chars, >= 2048 bytes.
        utf8_over = base + ("\u00e9" * 1020)
        self.assertLess(len(utf8_over), 2048)
        self.assertGreaterEqual(len(utf8_over.encode("utf-8")), 2048)
        self.assertTrue(n10.validate_pack_llms_txt(utf8_over))

    def test_validate_rejects_control_chars_missing_keys_bad_tokens_and_brands(self) -> None:
        valid = "needs=[fs.read] fails=[err] provide=[ok]\n"
        for ch in ("\x00", "\x07", "\x1b", "\r", "\x7f", "\x85", "\t"):
            errs = n10.validate_pack_llms_txt(valid + ch)
            self.assertTrue(any("control character" in e for e in errs), msg=repr(ch))

        for missing_key, text in (
            ("needs", "fails=[err] provide=[ok]\n"),
            ("fails", "needs=[fs.read] provide=[ok]\n"),
            ("provide", "needs=[fs.read] fails=[err]\n"),
            ("needs", "needs=fs.read fails=[err] provide=[ok]\n"),
        ):
            errs = n10.validate_pack_llms_txt(text)
            self.assertTrue(any(missing_key in e for e in errs), msg=text)

        self.assertTrue(n10.validate_pack_llms_txt("needs=[../bad] fails=[err] provide=[ok]\n"))
        self.assertTrue(n10.validate_pack_llms_txt("needs=[UPPER] fails=[err] provide=[ok]\n"))
        self.assertTrue(n10.validate_pack_llms_txt(""))
        self.assertTrue(n10.validate_pack_llms_txt(None))  # type: ignore[arg-type]
        self.assertTrue(n10.validate_pack_llms_txt(valid, max_bytes=True))  # type: ignore[arg-type]

        # Brand hygiene checks without literal uppercase tokens in source.
        self.assertTrue(n10.validate_pack_llms_txt(valid + _BRAND_UPPER))
        self.assertTrue(n10.validate_pack_llms_txt(valid + _BRAND_LOWER))
        with self.assertRaises(ValueError):
            n10.emit_pack_llms_txt(
                f"{_BRAND_LOWER}-pack",
                role="Bad brand",
                needs=["fs.read"],
                fails=["err"],
                provide=["ok"],
            )
        with self.assertRaises(ValueError):
            n10.emit_pack_llms_txt(
                "ok-pack",
                role="Bad\x1brole",
                needs=["fs.read"],
                fails=["err"],
                provide=["ok"],
            )

    def test_audit_existing_repo_llms_txt_and_security_guards(self) -> None:
        res = n10.audit_llms_txt_file()
        self.assertTrue(res["ok"], msg=res)
        self.assertLess(res["bytes"], 2048)
        self.assertEqual(res["keys_found"], ["needs", "fails", "provide"])

        with tempfile.TemporaryDirectory(prefix="polycc_n10_") as tmp:
            big = Path(tmp) / "oversize-llms.txt"
            big.write_text("needs=[a] fails=[b] provide=[c]\n" + ("z" * 20000), encoding="utf-8")
            big_res = n10.audit_llms_txt_file(big)
            self.assertFalse(big_res["ok"])
            self.assertTrue(any("exceeds read bound" in e for e in big_res["errors"]))

            ok_file = Path(tmp) / "ok-llms.txt"
            ok_file.write_text("needs=[fs.read] fails=[err] provide=[ok]\n", encoding="utf-8")
            fake_sym = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch("slsa_sbom_gate.os.lstat", return_value=fake_sym):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    n10.audit_llms_txt_file(ok_file)

    def test_every_dev_check_only_profile_blocked_by_slsa_gate(self) -> None:
        audit = n10.run_nxh_w8_11_audit()
        self.assertTrue(audit["ok"], msg=audit)
        self.assertEqual(audit["item"], "NXH-W8-11")
        self.assertLess(audit["emitted_sheet_bytes"], 2048)
        self.assertEqual(audit["emitted_sheet_errors"], [])

        iso = audit["dev_check_slsa_isolation"]
        picker_desc = dev_check_picker.build_picker_descriptor()
        expected_dev_only = [
            opt["id"] for opt in picker_desc["options"] if opt["dev_check_only"] is True
        ]
        self.assertGreater(iso["dev_check_only_count"], 0)
        self.assertEqual(iso["dev_check_only_count"], len(expected_dev_only))
        self.assertEqual(iso["slsa_blocked_count"], iso["dev_check_only_count"])
        self.assertEqual(iso["forged_override_blocked_count"], iso["dev_check_only_count"])
        self.assertEqual(iso["missing_from_picker"], [])
        self.assertEqual(iso["unblocked_by_slsa"], [])
        self.assertEqual(iso["forged_override_gaps"], [])
        self.assertEqual(iso["picker_release_gaps"], [])
        self.assertEqual(iso["invalid_fallbacks"], [])
        self.assertEqual(iso["production_profiles_rejected"], [])
        self.assertEqual(iso["brand_violations"], [])

        # Confirm tampered catalog enabling release_eligible fails closed.
        tampered = copy.deepcopy(polycc_driver.load_all_profiles_with_062())
        target = next(p for p in tampered["profiles"] if p.get("dev_check_only") is True)
        target["release_eligible"] = True
        with self.assertRaises(ValueError):
            n10.audit_dev_check_slsa_isolation(profiles_doc=tampered)


class TestWaveN10BilinearTensorRankRnD(unittest.TestCase):
    def test_2x2_all_16_basis_pairs_and_exact_op_counts(self) -> None:
        for r1 in range(2):
            for c1 in range(2):
                a = _basis_matrix(2, r1, c1)
                for r2 in range(2):
                    for c2 in range(2):
                        b = _basis_matrix(2, r2, c2)
                        self.assertEqual(
                            n10.matmul_2x2_strassen(a, b),
                            n10.matmul_2x2_naive(a, b),
                            msg=f"basis ({r1},{c1})x({r2},{c2})",
                        )
        naive_ops = n10.count_kernel_ops(n10.matmul_2x2_naive, 2)
        strassen_ops = n10.count_kernel_ops(n10.matmul_2x2_strassen, 2)
        self.assertEqual(naive_ops, {"muls": 8, "add_subs": 4, "total_scalar_ops": 12})
        self.assertEqual(strassen_ops, {"muls": 7, "add_subs": 18, "total_scalar_ops": 25})

    def test_3x3_all_81_basis_pairs_noncommutative_and_exact_op_counts(self) -> None:
        for r1 in range(3):
            for c1 in range(3):
                a = _basis_matrix(3, r1, c1)
                for r2 in range(3):
                    for c2 in range(3):
                        b = _basis_matrix(3, r2, c2)
                        self.assertEqual(
                            n10.matmul_3x3_laderman(a, b),
                            n10.matmul_3x3_naive(a, b),
                            msg=f"basis ({r1},{c1})x({r2},{c2})",
                        )

        # Verify noncommutative correctness using 2x2 block ring elements.
        rng = random.Random(20270102)
        ba = [
            [_Block2x2([[rng.randint(-4, 4) for _ in range(2)] for _ in range(2)]) for _ in range(3)]
            for _ in range(3)
        ]
        bb = [
            [_Block2x2([[rng.randint(-4, 4) for _ in range(2)] for _ in range(2)]) for _ in range(3)]
            for _ in range(3)
        ]
        self.assertEqual(n10.matmul_3x3_laderman(ba, bb), n10.matmul_3x3_naive(ba, bb))

        # Verify random integer matrices for both 2x2 and 3x3.
        for _ in range(25):
            a2 = [[rng.randint(-50, 50) for _ in range(2)] for _ in range(2)]
            b2 = [[rng.randint(-50, 50) for _ in range(2)] for _ in range(2)]
            self.assertEqual(n10.matmul_2x2_strassen(a2, b2), n10.matmul_2x2_naive(a2, b2))
            a3 = [[rng.randint(-50, 50) for _ in range(3)] for _ in range(3)]
            b3 = [[rng.randint(-50, 50) for _ in range(3)] for _ in range(3)]
            self.assertEqual(n10.matmul_3x3_laderman(a3, b3), n10.matmul_3x3_naive(a3, b3))

        naive_ops = n10.count_kernel_ops(n10.matmul_3x3_naive, 3)
        laderman_ops = n10.count_kernel_ops(n10.matmul_3x3_laderman, 3)
        self.assertEqual(naive_ops, {"muls": 27, "add_subs": 18, "total_scalar_ops": 45})
        self.assertEqual(laderman_ops["muls"], 23)
        self.assertGreater(laderman_ops["add_subs"], naive_ops["add_subs"])

    def test_rnd_study_tags_honesty_and_promotion_guard(self) -> None:
        s1 = n10.run_tensor_rank_rnd_study(iterations=50)
        s2 = n10.run_tensor_rank_rnd_study(iterations=50)
        self.assertEqual(s1["item"], "NXH-W9-08")
        self.assertEqual(s1["status"], "research_only_pre_peer_review")
        self.assertIs(s1["production_default"], False)
        self.assertIs(s1["peer_reviewed"], False)
        self.assertEqual(s1["provenance"]["reference_repo"], "openai/math")
        self.assertEqual(s1["provenance"]["reference_license"], "Apache-2.0")
        self.assertEqual(s1["deterministic_op_sha256"], s2["deterministic_op_sha256"])

        k2 = s1["kernels"]["matmul_2x2"]
        k3 = s1["kernels"]["matmul_3x3"]
        self.assertTrue(k2["exact_int_equal"])
        self.assertTrue(k3["exact_int_equal"])
        self.assertEqual(k2["muls_saved"], 1)
        self.assertEqual(k2["extra_add_subs"], 14)
        self.assertEqual(k2["breakeven_mul_to_add_cost_ratio"], 14.0)
        self.assertEqual(k3["muls_saved"], 4)
        self.assertEqual(
            k3["beats_naive_wall_time"],
            k3["warm_rank_reduced_ns_per_call"] < k3["warm_naive_ns_per_call"],
        )

        # Must refuse promotion even if wall time flag is forced True.
        with self.assertRaisesRegex(ValueError, "research_only_pre_peer_review"):
            n10.guard_rnd_production_promotion(s1)
        forged = copy.deepcopy(s1)
        forged["kernels"]["matmul_2x2"]["beats_naive_wall_time"] = True
        forged["kernels"]["matmul_3x3"]["beats_naive_wall_time"] = True
        with self.assertRaisesRegex(ValueError, "research_only_pre_peer_review"):
            n10.guard_rnd_production_promotion(forged)

        with self.assertRaises(ValueError):
            n10.matmul_2x2_strassen([[1, 2]], [[3, 4]])
        with self.assertRaises(ValueError):
            n10.matmul_3x3_laderman([[1, 2], [3, 4]], [[1, 2], [3, 4]])
        with self.assertRaises(ValueError):
            n10.run_tensor_rank_rnd_study(iterations=0)
        with self.assertRaises(ValueError):
            n10.run_tensor_rank_rnd_study(iterations=True)  # type: ignore[arg-type]

    def test_cli_smoke_and_brand_hygiene(self) -> None:
        script = str(_HERE / "wave_n10_llmstxt_and_tensor_rnd.py")
        proc = subprocess.run(
            [sys.executable, "-B", script, "--mode", "all", "--iterations", "50", "--compact"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        doc = json.loads(proc.stdout)
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["nxh_w8_11"]["ok"])
        self.assertEqual(doc["nxh_w9_08"]["status"], "research_only_pre_peer_review")
        self.assertIs(doc["nxh_w9_08"]["production_default"], False)
        self.assertEqual(slsa_sbom_gate.find_trademark_violations(doc, label="cli"), [])

        for path in (_HERE / "wave_n10_llmstxt_and_tensor_rnd.py", Path(__file__).resolve()):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(_BRAND_UPPER, text, msg=str(path))
            self.assertNotIn(_BRAND_LOWER, text.lower(), msg=str(path))
        self.assertTrue((REPO_ROOT / "readme.md").is_file())


if __name__ == "__main__":
    unittest.main()
