#!/usr/bin/env python3
"""PCC-ENT-02 ELF64 host object & symbol parity smoke using clang + readelf/objdump (Linux)."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

TEST_C = '#include <stdint.h>\nint64_t nexus_elf_probe(int64_t a, int64_t b) { return a + b; }\n'


def main() -> int:
    cc = shutil.which("clang") or shutil.which("gcc")
    readelf = shutil.which("readelf") or shutil.which("objdump")
    if not cc or not readelf:
        print(json.dumps({"ok": False, "status": "skipped_missing_toolchain"}))
        return 1

    with tempfile.TemporaryDirectory(prefix="polycc_elf_") as tmp:
        d = Path(tmp)
        src, obj = d / "probe.c", d / "probe.o"
        src.write_text(TEST_C, encoding="utf-8")
        c_proc = subprocess.run([cc, "-std=c17", "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, check=False)
        if c_proc.returncode != 0:
            print(json.dumps({"ok": False, "step": "compile", "stderr": c_proc.stderr[:300]}))
            return 1
        if Path(readelf).name.startswith("readelf"):
            hdr = subprocess.run([readelf, "-h", str(obj)], capture_output=True, text=True, check=False)
            syms = subprocess.run([readelf, "-s", str(obj)], capture_output=True, text=True, check=False)
            is_elf64 = "ELF64" in hdr.stdout
        else:
            hdr = subprocess.run([readelf, "-f", str(obj)], capture_output=True, text=True, check=False)
            syms = subprocess.run([readelf, "-t", str(obj)], capture_output=True, text=True, check=False)
            is_elf64 = "elf64" in hdr.stdout.lower()
        has_sym = "nexus_elf_probe" in syms.stdout
        ok = hdr.returncode == 0 and syms.returncode == 0 and is_elf64 and has_sym
        print(json.dumps({
            "ok": ok,
            "schema": "nexus-polycc.elf-abi-smoke.v1",
            "compiler": Path(cc).name,
            "obj_bytes": obj.stat().st_size,
            "elf64": is_elf64,
            "symbol_nexus_elf_probe_found": has_sym,
        }, indent=2))
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
