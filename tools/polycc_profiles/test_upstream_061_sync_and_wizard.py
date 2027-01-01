#!/usr/bin/env python3
"""Tests for clean-room 0.5.10 -> 0.6.1 sync, O(N) scan guard, and read-only repo_health_wizard."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import polycc_driver  # noqa: E402
import repo_health_wizard  # noqa: E402
import sarif_gate  # noqa: E402

REPO_ROOT = HERE.parents[1]
_UPPER_BRAND = "F" + "TLC"


def _snapshot_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root)).replace("\\", "/")
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


class TestUpstream061SyncAndWizard(unittest.TestCase):
    def test_cpp_0511_decltype_mvp_and_061_brace_copy_ctor_live(self) -> None:
        compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
        self.assertTrue(compilers, "expected at least one host C++ compiler (clang++ or g++)")
        exe_ext = ".exe" if os.name == "nt" else ""
        src_mvp = """\
struct Box {
    static inline int value = 42;
    static constexpr int* ptr = &value;
};
int main() {
    Box box;
    int* p(decltype(box)::ptr);
    return (*p == 42) ? 0 : 1;
}
"""
        src_brace_copy = """\
struct X {
    int tag;
    bool used_copy;
    explicit X(int v) : tag(v), used_copy(false) {}
    X(const X& other) : tag(other.tag), used_copy(true) {}
    operator int() const { return 999; }
};
int main() {
    X a(7);
    X b({a});
    return (b.used_copy && b.tag == 7) ? 0 : 2;
}
"""
        with tempfile.TemporaryDirectory(prefix="polycc_061_cpp_") as tmp:
            tdir = Path(tmp)
            mvp_cpp = tdir / "mvp.cpp"
            brace_cpp = tdir / "brace_copy.cpp"
            mvp_cpp.write_text(src_mvp, encoding="utf-8")
            brace_cpp.write_text(src_brace_copy, encoding="utf-8")
            for cxx in compilers:
                for label, src_path in (("mvp", mvp_cpp), ("brace", brace_cpp)):
                    out_bin = tdir / f"{cxx}_{label}{exe_ext}"
                    comp = subprocess.run(
                        [cxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", str(src_path), "-o", str(out_bin)],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(comp.returncode, 0, f"{cxx} {label} compile failed: {comp.stderr}")
                    run = subprocess.run([str(out_bin)], capture_output=True, text=True, check=False, timeout=15)
                    self.assertEqual(run.returncode, 0, f"{cxx} {label} runtime failed: rc={run.returncode}")

    def test_cuda_and_openmp_profiles_strictly_dev_check_only(self) -> None:
        merged = polycc_driver.load_all_profiles_with_060()
        self.assertEqual(len(merged["profiles"]), 36)
        for pid in ("cuda-dev-check", "openmp-c-cpp"):
            prof = polycc_driver.get_sync_060_profile(pid)
            self.assertIs(prof["dev_check_only"], True)
            self.assertIs(prof["experimental"], True)
            self.assertIs(prof["default_enabled"], False)
            self.assertIs(prof["release_eligible"], False)
            self.assertEqual(prof["roles"], ["dev-check"])

            res = polycc_driver.resolve_dev_check_profile(pid, mode="dev-check")
            self.assertTrue(res["dev_check_only"])
            self.assertFalse(res["release_eligible"])

            with self.assertRaisesRegex(ValueError, "ineligible"):
                polycc_driver.resolve_dev_check_profile(pid, mode="production")
            for rel_flag in ("-O2", "-O3", "/O2", "-DNDEBUG", "--release", "-Ofast"):
                with self.assertRaisesRegex(ValueError, "release flag"):
                    polycc_driver.resolve_dev_check_profile(pid, mode="dev-check", argv=[rel_flag, "main.cu"])

        cuda_map = polycc_driver.map_cuda_dev_check_flags([
            "nvcc", "-std=c++20", "-arch=sm_89", "-gencode", "arch=compute_80,code=sm_80",
            "-Xcompiler", "-Wall", "--expt-relaxed-constexpr", "-rdc=true",
            "--use_fast_math", "-c", "kernel.cu", "-o", "kernel.o",
        ])
        self.assertIn("--cuda-gpu-arch=sm_89", cuda_map["mapped_argv"])
        self.assertIn("--cuda-gpu-arch=sm_80", cuda_map["mapped_argv"])
        self.assertIn("--cuda-relaxed-constexpr-check", cuda_map["mapped_argv"])
        self.assertIn("--rdc-check-only", cuda_map["mapped_argv"])
        self.assertIn("-fsyntax-only", cuda_map["mapped_argv"])
        self.assertNotIn("kernel.o", cuda_map["mapped_argv"])
        self.assertTrue(cuda_map["warnings"])
        with self.assertRaises(ValueError):
            polycc_driver.map_cuda_dev_check_flags(["nvcc", "-Xcompiler", "-O3", "kernel.cu"])
        with self.assertRaises(ValueError):
            polycc_driver.map_cuda_dev_check_flags(["nvcc", "-arch=sm_89;whoami", "kernel.cu"])

        omp_map = polycc_driver.map_openmp_dev_check_flags(["clang", "-std=c23", "-Wall", "-c", "par.c", "-o", "par.o"])
        self.assertIn("-fopenmp", omp_map["mapped_argv"])
        self.assertIn("-fsyntax-only", omp_map["mapped_argv"])
        self.assertNotIn("par.o", omp_map["mapped_argv"])
        with self.assertRaises(ValueError):
            polycc_driver.map_openmp_dev_check_flags(["clang", "-fopenmp", "-O2", "par.c"])

    def test_linear_scan_guard_and_backtracking_rejection(self) -> None:
        # Linear ops/char ratio across scaling sizes
        ratios: list[float] = []
        for count in (50, 250, 1000):
            code = "\n".join(f"int f_{i}(int x) {{ return x + /* {{comment}} */ {i}; }}" for i in range(count))
            res = polycc_driver.scan_function_body_linear(code)
            self.assertTrue(res["ok"])
            self.assertEqual(res["body_count"], count)
            self.assertLessEqual(res["ops_per_char"], 1.0)
            ratios.append(res["ops_per_char"])
        self.assertLess(max(ratios) - min(ratios), 0.1)

        # Reject deep nesting, unbalanced braces, oversized input, unterminated string
        with self.assertRaisesRegex(ValueError, "nesting depth"):
            polycc_driver.scan_function_body_linear("(" * 130 + ")" * 130)
        with self.assertRaisesRegex(ValueError, "unbalanced"):
            polycc_driver.scan_function_body_linear("int f() { return 1; ")
        with self.assertRaisesRegex(ValueError, "max_bytes"):
            polycc_driver.scan_function_body_linear("a" * 1024, max_bytes=256)
        with self.assertRaisesRegex(ValueError, "unterminated"):
            polycc_driver.scan_function_body_linear('const char* s = "oops')

        # Reject super-linear nested quantifier regex patterns while allowing safe linear ones
        polycc_driver.reject_superlinear_pattern(r"^[a-z0-9_]+$")
        for evil in (r"(a+)+", r"(.*)*", r"(\w+){2,5}", r"((a|b)+)+"):
            with self.assertRaisesRegex(ValueError, "super-linear", msg=evil):
                polycc_driver.reject_superlinear_pattern(evil)

    def test_repo_health_wizard_readonly_sarif_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_wiz_") as tmp:
            repo = Path(tmp) / "sample_repo"
            repo.mkdir()
            (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            (repo / "kernel.cu").write_text("__global__ void k() {}\n", encoding="utf-8")
            (repo / "par.c").write_text("#include <omp.h>\n#pragma omp parallel for\nvoid f(){}\n", encoding="utf-8")
            before = _snapshot_tree(repo)

            report = repo_health_wizard.diagnose_repo(repo)
            after = _snapshot_tree(repo)
            self.assertEqual(before, after, "repo_health_wizard must perform 0 mutations")
            self.assertIs(report["read_only"], True)
            self.assertEqual(report["files_written"], 0)
            self.assertLess(report["duration_ms"], 1000.0)
            self.assertTrue(report["within_sla_1s"])
            self.assertIn("cuda", report["ecosystems"])
            self.assertIn("openmp", report["ecosystems"])
            rec_ids = {r["profile_id"] for r in report["recommended_profiles"]}
            self.assertIn("cuda-dev-check", rec_ids)
            self.assertIn("openmp-c-cpp", rec_ids)
            self.assertEqual(sarif_gate.validate_sarif_210(report["sarif"]), [])

            # Mocked lstat symlink refusal (deterministic across unprivileged Windows hosts)
            fake_link_stat = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            with mock.patch("repo_health_wizard.os.lstat", return_value=fake_link_stat):
                with self.assertRaisesRegex(ValueError, "CWE-59"):
                    repo_health_wizard.diagnose_repo(repo)

            # Nested symlink skipped safely when host allows creating symlinks
            link_path = repo / "evil_link"
            try:
                os.symlink(repo / "par.c", link_path)
            except (OSError, NotImplementedError):
                pass
            else:
                rep_link = repo_health_wizard.diagnose_repo(repo)
                self.assertGreaterEqual(rep_link["symlinks_refused"], 1)

            # CLI smoke check (sarif format)
            cli = subprocess.run(
                [sys.executable, "-B", str(HERE / "repo_health_wizard.py"), str(repo), "--format", "sarif"],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertEqual(sarif_gate.validate_sarif_210(json.loads(cli.stdout)), [])

    def test_no_forbidden_uppercase_trademark_in_new_files(self) -> None:
        targets = (
            REPO_ROOT / "docs" / "UPSTREAM-SYNC-061.md",
            HERE / "repo_health_wizard.py",
            Path(__file__).resolve(),
        )
        for path in targets:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(_UPPER_BRAND, text, f"forbidden uppercase brand found in {path}")
        self.assertTrue((REPO_ROOT / "readme.md").is_file(), "lowercase readme.md must remain intact")


if __name__ == "__main__":
    unittest.main()
