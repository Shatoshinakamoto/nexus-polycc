#!/usr/bin/env python3
"""PCC-ENT-03 PE/COFF host object & export parity smoke using clang + GNU objdump."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

TEST_C = '#include <stdint.h>\nint64_t nexus_pe_probe(int64_t a, int64_t b) { return a + b; }\n'


def main() -> int:
    cc = shutil.which("clang") or shutil.which("gcc")
    objdump = shutil.which("objdump")
    if not cc or not objdump:
        print(json.dumps({"ok": False, "status": "skipped_missing_toolchain"}))
        return 1

    with tempfile.TemporaryDirectory(prefix="polycc_pe_") as tmp:
        d = Path(tmp)
        src, obj = d / "probe.c", d / "probe.o"
        src.write_text(TEST_C, encoding="utf-8")
        c_proc = subprocess.run([cc, "-std=c17", "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, check=False)
        if c_proc.returncode != 0:
            print(json.dumps({"ok": False, "step": "compile", "stderr": c_proc.stderr[:300]}))
            return 1
        hdr = subprocess.run([objdump, "-f", str(obj)], capture_output=True, text=True, check=False)
        syms = subprocess.run([objdump, "-t", str(obj)], capture_output=True, text=True, check=False)
        is_coff = "pe-x86-64" in hdr.stdout or "coff-x86-64" in hdr.stdout
        has_sym = "nexus_pe_probe" in syms.stdout
        ok = hdr.returncode == 0 and syms.returncode == 0 and is_coff and has_sym
        print(json.dumps({
            "ok": ok,
            "schema": "nexus-polycc.pe-abi-smoke.v1",
            "compiler": Path(cc).name,
            "obj_bytes": obj.stat().st_size,
            "coff_x86_64": is_coff,
            "symbol_nexus_pe_probe_found": has_sym,
        }, indent=2))
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
