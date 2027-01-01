#!/usr/bin/env python3
"""Unit tests for PCC-ENT-09 & PCC-ENT-10 (closed_world_detector.py)."""
from __future__ import annotations

import unittest

from closed_world_detector import detect_closed_world_hazards


class TestClosedWorldDetector(unittest.TestCase):
    def test_detects_macro_bmi_archive_and_win_ts_fallback(self) -> None:
        res = detect_closed_world_hazards(
            sources={
                "macro.c": "#define MK(a, b) a##b\nint MK(x, 1) = 0;\n",
                "AppView.tsx": "export const x = 1;\n",
            },
            artifacts=["std.bmi", "libfoo.a", "bar.lib"],
            platform_name="nt",
            ftl_ts_available=False,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["ts_fallback"], "tsc --incremental")
        codes = {h["code"] for h in res["hazards"]}
        self.assertIn("PCC-ENT-10-MACRO-POLLUTION", codes)
        self.assertIn("PCC-ENT-10-STALE-BMI", codes)
        self.assertIn("PCC-ENT-10-PREBUILT-ARCHIVE", codes)
        self.assertIn("PCC-ENT-09-WIN-CASE", codes)
        self.assertIn("PCC-ENT-09-FTL-TS-FALLBACK", codes)

    def test_clean_input_passes(self) -> None:
        res = detect_closed_world_hazards(
            sources={"main.c": "int main(void) { return 0; }\n"},
            artifacts=[],
            platform_name="posix",
            ftl_ts_available=True,
        )
        self.assertTrue(res["ok"])
        self.assertIsNone(res["ts_fallback"])


if __name__ == "__main__":
    unittest.main()
