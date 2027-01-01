#!/usr/bin/env python3
"""nexus-polycc Phase 3 in-process BV2-IR v1 bridge (zero subprocess spawn per file).

Validates `bloodv2.ir.v1` JSON directly and emits SARIF 2.1.0 diagnostics when:
  - schema != 'bloodv2.ir.v1'
  - unsafe identifier (CWE-94/CWE-78)
  - non-empty `needs` in pure subset
  - dev-check-only companion requested for production release mode
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from polycc_driver import load_profiles, normalize_sarif

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")


def check_bv2_ir_in_process(doc: dict[str, Any], *, uri: str = "module.bv2.json", release_mode: bool = False) -> dict[str, Any]:
    """Validate BV2-IR v1 without spawning a subprocess; return SARIF 2.1.0 report."""
    lines: list[str] = []
    if not isinstance(doc, dict):
        lines.append(f"{uri}:1:1: error: BV2-IR root document must be an object")
        doc = {}
    if doc.get("schema") != "bloodv2.ir.v1":
        lines.append(f"{uri}:1:1: error: invalid schema (expected bloodv2.ir.v1)")
    mod = doc.get("module", "")
    if not isinstance(mod, str) or not IDENT_RE.fullmatch(mod):
        lines.append(f"{uri}:1:1: error: invalid module identifier {mod!r}")
    funcs = doc.get("functions")
    if not isinstance(funcs, list) or not funcs:
        lines.append(f"{uri}:1:1: error: functions must be a non-empty list")
    else:
        for idx, fn in enumerate(funcs, start=1):
            if not isinstance(fn, dict):
                lines.append(f"{uri}:{idx}:1: error: function entry must be an object")
                continue
            fname = fn.get("name", "")
            if not isinstance(fname, str) or not IDENT_RE.fullmatch(fname):
                lines.append(f"{uri}:{idx}:1: error: invalid function identifier {fname!r}")
            if fn.get("needs") not in ([], None):
                lines.append(f"{uri}:{idx}:1: error: non-empty needs not permitted in pure v0.2 subset")
    if release_mode:
        profiles = load_profiles()
        by_id = {p["id"]: p for p in profiles["profiles"]}
        bv2 = by_id.get("bloodv2-bv2ir", {})
        if bv2.get("experimental"):
            fb = bv2.get("production_fallback_id", "rustc-production")
            lines.append(f"{uri}:1:1: error: bloodv2-bv2ir is dev-check-only; compile release with {fb}")
    sarif = normalize_sarif("\n".join(lines), tool_name="nexus-polycc")
    sarif["runs"][0]["properties"] = {"mode": "in_process_bv2_bridge", "release_mode": release_mode}
    return sarif


def check_file(path: Path, *, release_mode: bool = False) -> dict[str, Any]:
    return check_bv2_ir_in_process(json.loads(path.read_text(encoding="utf-8")), uri=path.name, release_mode=release_mode)
