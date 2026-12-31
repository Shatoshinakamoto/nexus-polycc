#!/usr/bin/env python3
"""Unit and live-host tests for nexus-polycc Phase 2 edition drift harness."""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import edition_drift_harness as edh


class EditionDriftHarnessTests(unittest.TestCase):
    def test_missing_compilers_reported_honestly(self) -> None:
        report = edh.run_edition_drift(which_fn=lambda _: None)
        self.assertEqual(report["schema"], edh.SCHEMA_VERSION)
        self.assertEqual(report["project"], "nexus-polycc")
        self.assertEqual(report["summary"]["missing"], len(edh.DEFAULT_SPECS))
        self.assertEqual(report["summary"]["supported"], 0)
        self.assertEqual(report["baseline_regressions"], [])

    def test_classifies_baseline_regression_and_future_drift(self) -> None:
        spec_base = edh.ProbeSpec("c-base", "gcc", ("gcc",), "c17", True, "a.c", "int x;\n", ("-std=c17", "{src}"))
        spec_next = edh.ProbeSpec("r-next", "rustc", ("rustc",), "rust-2027", False, "a.rs", "fn f() {}\n", ("--edition=2027", "{src}"))

        def fake_runner(argv: list[str]) -> tuple[int, str]:
            if "--edition=2027" in argv:
                return 1, "error: invalid value '2027' for '--edition'"
            return 1, "internal compiler error"

        report = edh.run_edition_drift(
            specs=(spec_base, spec_next),
            which_fn=lambda name: f"/fake/{name}",
            runner_fn=fake_runner,
        )
        self.assertEqual(report["baseline_regressions"], ["c-base"])
        self.assertEqual(report["drift_flags"], ["r-next:rust-2027:unsupported"])
        self.assertEqual(report["summary"], {"supported": 0, "unsupported": 1, "missing": 0, "error": 1})

    def test_timeout_recorded_as_error_without_crash(self) -> None:
        spec = edh.ProbeSpec("slow", "gcc", ("gcc",), "c17", True, "a.c", "int x;\n", ("{src}",))

        def timeout_runner(_argv: list[str]) -> tuple[int, str]:
            raise subprocess.TimeoutExpired(cmd="gcc", timeout=1)

        report = edh.run_edition_drift(
            specs=(spec,),
            which_fn=lambda name: f"/fake/{name}",
            runner_fn=timeout_runner,
        )
        self.assertEqual(report["results"][0]["status"], "error")
        self.assertIn("timed out", report["results"][0]["detail"])
        self.assertEqual(report["baseline_regressions"], ["slow"])

    def test_live_host_probes_zero_baseline_regressions(self) -> None:
        report = edh.run_edition_drift()
        self.assertGreater(report["summary"]["supported"], 0)
        self.assertEqual(
            report["baseline_regressions"],
            [],
            f"Unexpected baseline regressions: {report['baseline_regressions']} / {report['results']}",
        )


if __name__ == "__main__":
    unittest.main()
