#!/usr/bin/env python3
"""PCC-ENT-15 trademark hygiene gate: ensures `nexus-polycc` never markets itself as `"FTLC"`.

Respects Rysana, Inc.'s trademark on `"FTLC"` while allowing accurate attribution
notices (e.g., `fork of rysana-os/ftlc`, `FTLC trademark`, `never emit 'FTLC'`).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED_MARKERS = (
    "trademark",
    "rysana",
    "upstream-ftlc",
    "ftlc-dev-check",
    "ftlc-v2",
    "never ",
    "fork of",
    "renamed",
    "binary_names",
    "production_fallback",
)
PROFILES_DIR = ROOT / "profiles"


def scan_profiles() -> list[str]:
    violations: list[str] = []
    for pfile in sorted(PROFILES_DIR.glob("*.json")):
        doc = json.loads(pfile.read_text(encoding="utf-8"))
        proj = doc.get("project")
        if proj is not None and proj != "nexus-polycc":
            violations.append(f"{pfile.name}: project field is {proj!r} (expected 'nexus-polycc')")
        for prof in doc.get("profiles", []):
            pid = str(prof.get("id", "") or "")
            if "ftlc" in pid.lower() and not any(m in pid.lower() for m in ALLOWED_MARKERS):
                violations.append(f"{pfile.name}:{pid}: id claims FTLC brand")
            fam = str(prof.get("family", "") or "")
            if "ftlc" in fam.lower() and not any(m in fam.lower() for m in ALLOWED_MARKERS):
                violations.append(f"{pfile.name}:{pid}: family claims FTLC brand ({fam!r})")
            for bname in prof.get("binary_names", []) or []:
                bs = str(bname or "")
                if "ftlc" in bs.lower() and not any(m in bs.lower() for m in ALLOWED_MARKERS):
                    violations.append(f"{pfile.name}:{pid}: binary_names claims FTLC brand ({bs!r})")
            disp = str(prof.get("display_name", "") or "")
            if "ftlc" in disp.lower() and not any(m in disp.lower() for m in ALLOWED_MARKERS):
                violations.append(f"{pfile.name}:{prof.get('id')}: display_name claims FTLC brand ({disp!r})")
    return violations


def main() -> int:
    violations = scan_profiles()
    print(json.dumps({"ok": not violations, "gate": "PCC-ENT-15-brand-leak", "violations": violations}, indent=2))
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
