#!/usr/bin/env python3
"""PCC-ENT-09 & PCC-ENT-10: Closed-World C/C++/TS Hazard Detector.

Scans C/C++/TS inputs for closed-world hazards:
  - `#define` token-pasting (`##`) macro pollution (C/C++)
  - stale `.bmi` C++20 module artifacts
  - prebuilt `.a`/`.lib` ABI mismatch references
  - Windows `ftl-ts` case-sensitivity / missing-binary fallback to `tsc --incremental`
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any

TOKEN_PASTE_RE = re.compile(r"^\s*#\s*define\b.*##", re.MULTILINE)


def detect_closed_world_hazards(
    *,
    sources: dict[str, str] | None = None,
    artifacts: list[str] | None = None,
    platform_name: str | None = None,
    ftl_ts_available: bool | None = None,
) -> dict[str, Any]:
    hazards: list[dict[str, str]] = []
    plat = platform_name or os.name

    for filename, text in (sources or {}).items():
        if TOKEN_PASTE_RE.search(text):
            hazards.append(
                {
                    "code": "PCC-ENT-10-MACRO-POLLUTION",
                    "file": filename,
                    "detail": "Preprocessor token-pasting (##) macro detected; closed-world fast-check may diverge.",
                }
            )
        if plat == "nt" and filename.lower().endswith((".ts", ".tsx")):
            if any(ch.isupper() for ch in Path(filename).name):
                hazards.append(
                    {
                        "code": "PCC-ENT-09-WIN-CASE",
                        "file": filename,
                        "detail": "Mixed-case TypeScript filename on Windows; verify import case-sensitivity.",
                    }
                )

    for art in artifacts or []:
        low = art.lower()
        if low.endswith(".bmi"):
            hazards.append(
                {
                    "code": "PCC-ENT-10-STALE-BMI",
                    "file": art,
                    "detail": "Prebuilt C++20 .bmi module artifact detected; rebuild with host compiler on mismatch.",
                }
            )
        elif low.endswith((".a", ".lib")):
            hazards.append(
                {
                    "code": "PCC-ENT-10-PREBUILT-ARCHIVE",
                    "file": art,
                    "detail": "Prebuilt static archive (.a/.lib) detected; verify ABI parity with host toolchain.",
                }
            )

    has_ftl_ts = ftl_ts_available if ftl_ts_available is not None else (shutil.which("ftl-ts") is not None)
    ts_fallback = None if has_ftl_ts else "tsc --incremental"
    if not has_ftl_ts and any(f.lower().endswith((".ts", ".tsx")) for f in (sources or {})):
        hazards.append(
            {
                "code": "PCC-ENT-09-FTL-TS-FALLBACK",
                "file": "<toolchain>",
                "detail": "ftl-ts binary not found; falling back to tsc --incremental.",
            }
        )

    return {"ok": len(hazards) == 0, "ts_fallback": ts_fallback, "hazards": hazards}
