#!/usr/bin/env python3
"""Unit tests for PCC-ENT-08 (`bench_pcc_ent08.py`)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bench_pcc_ent08 as bench  # noqa: E402


class TestBenchPccEnt08(unittest.TestCase):
    def test_synthetic_13lib_materializes_deterministic_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            inc1, c1, cpp1 = bench.materialize_synthetic_13lib(Path(t1))
            inc2, c2, cpp2 = bench.materialize_synthetic_13lib(Path(t2))
            self.assertEqual(len(c1), 13)
            self.assertEqual(len(cpp1), 13)
            self.assertEqual(
                bench.fixture_fingerprint(c1, inc1),
                bench.fixture_fingerprint(c2, inc2),
            )
            self.assertEqual(
                bench.fixture_fingerprint(cpp1, inc1),
                bench.fixture_fingerprint(cpp2, inc2),
            )

    def test_probe_compiler_reports_absent_ftlc_honestly(self) -> None:
        with mock.patch("bench_pcc_ent08.shutil.which", return_value=None):
            res = bench.probe_compiler("ftlc")
        self.assertFalse(res["present"])
        self.assertEqual(res["status"], "absent")
        self.assertIsNone(res["path"])
        self.assertIsNone(res["version"])
        self.assertIn("not found", res["reason"])

        missing_explicit = bench.probe_compiler("ftlc", explicit_path="/nonexistent/path/ftlc")
        self.assertFalse(missing_explicit["present"])
        self.assertEqual(missing_explicit["status"], "absent")

    def test_square_gate_verdicts_all_four_dispositions(self) -> None:
        default_on = bench.compute_square_gate_verdict(
            name="driver",
            present=True,
            experimental=False,
            warm_per_header_p95_ms=4.2,
            pass_count=13,
            total_headers=13,
            peak_rss_mib=32.0,
            parent_rss_delta_mib=1.0,
            external_deps=False,
        )
        self.assertEqual(default_on["disposition"], "Default-On")

        opt_in_absent = bench.compute_square_gate_verdict(
            name="ftlc",
            present=False,
            experimental=True,
            warm_per_header_p95_ms=None,
            pass_count=0,
            total_headers=13,
            peak_rss_mib=None,
            parent_rss_delta_mib=None,
            external_deps=True,
            live_ftlc_present=False,
            require_live_ftlc=True,
        )
        self.assertEqual(opt_in_absent["disposition"], "Opt-In Switchable")
        self.assertFalse(opt_in_absent["corners"]["accuracy_parity"]["pass"])

        sidecar = bench.compute_square_gate_verdict(
            name="heavy-cc",
            present=True,
            experimental=False,
            warm_per_header_p95_ms=100.0,
            pass_count=13,
            total_headers=13,
            peak_rss_mib=900.0,
            parent_rss_delta_mib=5.0,
            external_deps=True,
        )
        self.assertEqual(sidecar["disposition"], "External Sidecar")

        rejected = bench.compute_square_gate_verdict(
            name="bad-brand",
            present=True,
            experimental=False,
            warm_per_header_p95_ms=10.0,
            pass_count=13,
            total_headers=13,
            peak_rss_mib=20.0,
            parent_rss_delta_mib=1.0,
            external_deps=False,
            hard_invariant_failed=True,
        )
        self.assertEqual(rejected["disposition"], "Reject")

        rejected_slow_fail = bench.compute_square_gate_verdict(
            name="slow-broken",
            present=True,
            experimental=False,
            warm_per_header_p95_ms=2500.0,
            pass_count=0,
            total_headers=13,
            peak_rss_mib=50.0,
            parent_rss_delta_mib=1.0,
            external_deps=True,
        )
        self.assertEqual(rejected_slow_fail["disposition"], "Reject")

    def test_bench_polycc_driver_separates_cold_and_warm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inc, c_hdrs, _ = bench.materialize_synthetic_13lib(Path(tmp))
            row = bench.bench_polycc_driver(
                "synthetic_13lib_c",
                c_hdrs,
                inc,
                compiler_name="clang",
                std_flag="-std=c11",
                warm_runs=3,
            )
            self.assertTrue(row["present"])
            self.assertEqual(row["headers"], 13)
            self.assertEqual(row["pass_count"], 13)
            self.assertEqual(row["fail_count"], 0)
            self.assertEqual(len(row["warm_run_totals_ms"]), 3)
            self.assertGreaterEqual(row["cold_total_ms"], 0.0)
            self.assertGreaterEqual(row["warm_total_median_ms"], 0.0)
            self.assertEqual(row["sarif_valid_count"], 1)
            self.assertEqual(row["sarif_invalid_count"], 0)

    def test_missing_p2pgpu_falls_back_to_synthetic_13lib_and_renders_md(self) -> None:
        orig_probe = bench.probe_compiler

        def fake_probe(name: str, *, explicit_path: str | None = None) -> dict[str, object]:
            if name == "ftlc":
                return {
                    "name": "ftlc",
                    "present": False,
                    "status": "absent",
                    "path": None,
                    "version": None,
                    "reason": "mocked absent for fallback test",
                }
            return orig_probe(name, explicit_path=explicit_path)

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench, "probe_compiler", side_effect=fake_probe):
            missing = Path(tmp) / "does-not-exist"
            report = bench.run_benchmark(
                p2pgpu_dir=missing,
                synthetic_only=False,
                warm_runs=1,
                max_headers=2,
            )
            self.assertEqual(report["schema"], bench.SCHEMA)
            self.assertFalse(report["fixtures"]["p2pgpu_headers"]["present"])
            self.assertEqual(report["fixtures"]["p2pgpu_headers"]["fallback"], "synthetic_13lib")
            self.assertTrue(report["fixtures"]["synthetic_13lib_c"]["present"])
            self.assertTrue(report["fixtures"]["synthetic_13lib_cpp"]["present"])
            self.assertFalse(report["live_ftlc_present"])
            self.assertEqual(report["overall_verdict"]["disposition"], "Opt-In Switchable")

            md = bench.render_markdown(report)
            self.assertIn("Cold Total (ms)", md)
            self.assertIn("Warm Median (ms)", md)
            self.assertIn("Peak Child RSS (MiB)", md)
            self.assertIn("4-Corner Square Gate", md)
            self.assertIn("OS filesystem page cache", md)
            json_block = md.split("```json\n", 1)[1].split("\n```", 1)[0]
            parsed = json.loads(json_block)
            self.assertEqual(parsed["gate"], "PCC-ENT-08")


if __name__ == "__main__":
    unittest.main()
