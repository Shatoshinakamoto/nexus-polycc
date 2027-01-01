#!/usr/bin/env python3
"""Offline `polycc-llms.txt` capability sheet generator (< 2 KiB) & security-flag verifier (`PCC-ENT-19`).

Emits a concise, agent-readable offline capability sheet for `nexus-polycc`
declaring explicit `needs`/`fails`/`provide` contracts and auditing compiler
security-hardening flags under `CCR-6` (`argv`-only, zero `shell=True`).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
import polycc_driver  # noqa: E402

MAX_LLMS_TXT_BYTES = 2048
REQUIRED_SECURITY_FLAGS = ("-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-Wformat-security")


def generate_llms_txt() -> str:
    doc = polycc_driver.load_all_profiles()
    total = len(doc["profiles"])
    exp = sum(1 for p in doc["profiles"] if p.get("experimental"))
    prod = total - exp
    lines = [
        "# nexus-polycc (offline agent contract)",
        "",
        "Role: Multi-compiler driver, compile_commands ingest, SARIF 2.1.0 normalizer, Dual-Compiler gate.",
        f"Profiles: {total} total ({prod} production, {exp} dev-check-only experimental; default_enabled: false).",
        "",
        "## Capability Contracts",
        "- validate-profiles: needs=[fs.read] fails=[schema_error,missing_fallback] provide=[profiles.verified]",
        "- ingest-compile-commands: needs=[fs.read] fails=[path_traversal,unsafe_token,experimental_release_blocked] provide=[argv.sanitized,dual_compiler.route]",
        "- normalize-sarif: needs=[fs.read] fails=[brand_leak,schema_error] provide=[sarif.2.1.0]",
        "- bv2-bridge: needs=[fs.read] fails=[invalid_ir,non_empty_needs,experimental_release_blocked] provide=[bv2ir.checked,sarif.2.1.0]",
        "",
        "## Dual-Compiler Hard Rule",
        "- Experimental profiles are NEVER used for production/release (-O2/-O3//O2/-DNDEBUG).",
        "- Every experimental profile declares a non-experimental production_fallback_id.",
        "",
        "## Security-Flag Baseline (C/C++ Release)",
        f"- {' '.join(REQUIRED_SECURITY_FLAGS)}",
        "- Zero shell=True; argv-only invocation (CCR-6); reject '..' traversal (CWE-22).",
        "",
        "## Fast CLI",
        "- python tools/polycc_profiles/polycc_driver.py validate-profiles --all-profiles",
        "- python tools/polycc_profiles/brand_leak_gate.py",
        "- python tools/polycc_profiles/sarif_gate.py <report.sarif.json>",
    ]
    text = "\n".join(lines) + "\n"
    size = len(text.encode("utf-8"))
    if size >= MAX_LLMS_TXT_BYTES:
        raise ValueError(f"polycc-llms.txt exceeds {MAX_LLMS_TXT_BYTES} bytes ({size})")
    return text


def audit_security_flags(argv: list[str]) -> dict[str, Any]:
    """Verify a C/C++ release argv carries baseline hardening flags and zero unsafe tokens."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    unsafe = [tok for tok in argv if not isinstance(tok, str) or not polycc_driver._is_safe_token(tok)]
    missing = [flag for flag in REQUIRED_SECURITY_FLAGS if flag not in argv]
    return {
        "ok": not unsafe and not missing,
        "unsafe_tokens": unsafe,
        "missing_flags": missing,
        "checked_flags": list(REQUIRED_SECURITY_FLAGS),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate <2 KiB polycc-llms.txt capability sheet")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    text = generate_llms_txt()
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8", newline="\n")
        print(json.dumps({"ok": True, "path": str(args.out), "bytes": len(text.encode("utf-8"))}))
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
