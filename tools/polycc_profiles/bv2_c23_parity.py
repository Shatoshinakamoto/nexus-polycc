#!/usr/bin/env python3
"""PCC-ENT-12: End-to-end BV2-IR v1 -> C23/C2x parity harness.

Emits 20 varied `bloodv2.ir.v1` modules via `nexus-blood`'s `bv2emit.py`
(`c` and `c_freestanding` targets), validates them in-process via
`bv2_bridge.check_bv2_ir_in_process`, compiles them with host `clang`/`gcc`
(`-std=c2x -fsyntax-only` or `-c`), and verifies `release_mode=True` hard-block.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from bv2_bridge import check_bv2_ir_in_process

BLOODV2_EMIT_DIR = Path(__file__).resolve().parents[3] / "bloodv2" / "tools" / "bv2emit"


def _import_bv2emit():
    if str(BLOODV2_EMIT_DIR) not in sys.path:
        sys.path.insert(0, str(BLOODV2_EMIT_DIR))
    import bv2emit  # type: ignore
    return bv2emit


def build_20_sample_modules() -> list[dict[str, Any]]:
    """Return 20 varied valid `bloodv2.ir.v1` modules."""
    samples: list[dict[str, Any]] = []
    for i in range(1, 21):
        mod_name = f"mod_sample_{i:02d}"
        if i % 4 == 1:
            expr = {"kind": "add", "left": {"kind": "var", "name": "a"}, "right": {"kind": "var", "name": "b"}}
            params = [{"name": "a", "type": "i64"}, {"name": "b", "type": "i64"}]
        elif i % 4 == 2:
            expr = {"kind": "sub", "left": {"kind": "var", "name": "x"}, "right": {"kind": "int", "value": i}}
            params = [{"name": "x", "type": "i64"}]
        elif i % 4 == 3:
            expr = {"kind": "mul", "left": {"kind": "var", "name": "x"}, "right": {"kind": "int", "value": 3}}
            params = [{"name": "x", "type": "i64"}]
        else:
            expr = {"kind": "add", "left": {"kind": "var", "name": "a"}, "right": {"kind": "int", "value": i * 7}}
            params = [{"name": "a", "type": "i64"}]
        samples.append(
            {
                "schema": "bloodv2.ir.v1",
                "module": mod_name,
                "functions": [
                    {
                        "name": f"fn_{i:02d}",
                        "params": params,
                        "return_type": "i64",
                        "needs": [],
                        "fails": [],
                        "body": expr,
                    }
                ],
                "entry": {"function": f"fn_{i:02d}", "args": [i] * len(params)},
            }
        )
    return samples


def detect_c_compilers() -> list[str]:
    found: list[str] = []
    for cc in ("clang", "gcc"):
        if shutil.which(cc):
            found.append(cc)
    return found


def run_parity_suite(compilers: list[str] | None = None) -> dict[str, Any]:
    bv2emit = _import_bv2emit()
    samples = build_20_sample_modules()
    ccs = compilers if compilers is not None else detect_c_compilers()
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="bv2_c23_parity_") as tmp:
        tmp_path = Path(tmp)
        for doc in samples:
            mod = doc["module"]
            sarif_dev = check_bv2_ir_in_process(doc, uri=f"{mod}.bv2.json", release_mode=False)
            dev_errs = len(sarif_dev["runs"][0]["results"])

            sarif_rel = check_bv2_ir_in_process(doc, uri=f"{mod}.bv2.json", release_mode=True)
            rel_errs = len(sarif_rel["runs"][0]["results"])

            c_hosted = bv2emit.emit(doc, "c")
            c_free = bv2emit.emit(doc, "c_freestanding")

            c_file = tmp_path / f"{mod}_hosted.c"
            f_file = tmp_path / f"{mod}_free.c"
            c_file.write_text(c_hosted, encoding="utf-8", newline="\n")
            f_file.write_text(c_free, encoding="utf-8", newline="\n")

            cc_ok: dict[str, bool] = {}
            for cc in ccs:
                r1 = subprocess.run([cc, "-std=c2x", "-fsyntax-only", str(c_file)], capture_output=True, text=True, check=False)
                r2 = subprocess.run([cc, "-std=c2x", "-ffreestanding", "-fsyntax-only", str(f_file)], capture_output=True, text=True, check=False)
                cc_ok[cc] = (r1.returncode == 0) and (r2.returncode == 0)

            results.append(
                {
                    "module": mod,
                    "dev_errors": dev_errs,
                    "release_blocked": rel_errs >= 1,
                    "compilers": cc_ok,
                }
            )

    all_ok = all(r["dev_errors"] == 0 and r["release_blocked"] and all(r["compilers"].values()) for r in results)
    return {"ok": all_ok, "count": len(results), "compilers": ccs, "results": results}


if __name__ == "__main__":
    import json
    print(json.dumps(run_parity_suite(), indent=2))
