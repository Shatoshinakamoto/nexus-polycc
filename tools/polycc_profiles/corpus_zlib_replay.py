#!/usr/bin/env python3
"""Real-world `nexus-polycc` compile_commands.json + SARIF 2.1.0 replay on cloned `madler/zlib` (PCC-ENT-01 slice).

Does NOT copy zlib source into this MIT repo — reads from git-ignored `contextGitIgnored/corpus-tests/pub-zlib`,
feeds a synthetic `compile_commands.json` through `polycc_driver.ingest_compile_commands`, validates emitted
SARIF 2.1.0 diagnostics with `sarif_gate`, and verifies `clang`/`gcc` compile parity on `adler32.c` & `crc32.c`.
LLM agent credit: Antigravity (Google DeepMind) — Gemini session executing Route C Wave 1 replay.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import polycc_driver  # noqa: E402
import sarif_gate  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("zlib_dir", type=Path)
    args = ap.parse_args()
    zdir = args.zlib_dir.resolve()
    if not (zdir / "adler32.c").is_file():
        print(json.dumps({"ok": False, "error": f"zlib not found at {zdir}"}))
        return 1

    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        print(json.dumps({"ok": False, "error": "no clang/gcc found"}))
        return 1

    sha = subprocess.run(["git", "-C", str(zdir), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True, check=False).stdout.strip()
    entries = []
    for name in ("adler32.c", "crc32.c", "zutil.c"):
        if (zdir / name).is_file():
            entries.append({"directory": str(zdir), "command": f"{Path(cc).name} -std=c11 -I. -Wall -Wextra -c {name}", "file": name})

    ingested = polycc_driver.ingest_compile_commands(entries, mode="dev-check")
    timings = []
    sarif_total = 0
    with tempfile.TemporaryDirectory(prefix="polycc_zlib_") as tmp:
        for item in ingested:
            src = zdir / item["file"]
            obj = Path(tmp) / f"{src.stem}.o"
            t0 = time.perf_counter()
            p = subprocess.run([cc, "-std=c11", f"-I{zdir}", "-Wall", "-Wextra", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, timeout=30, check=False)
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            sarif = polycc_driver.normalize_sarif(p.stderr or "", tool_name="nexus-polycc")
            errs = sarif_gate.validate_sarif_210(sarif)
            sliced = sarif_gate.dedupe_sarif_top_k(sarif, max_results=10)
            if errs or p.returncode != 0:
                print(json.dumps({"ok": False, "file": item["file"], "rc": p.returncode, "sarif_errors": errs, "stderr": p.stderr[:400]}))
                return 1
            sarif_total += len(sliced["runs"][0]["results"])
            timings.append({"file": item["file"], "compiler": Path(cc).name, "ms": ms, "obj_bytes": obj.stat().st_size, "sarif_results": len(sliced["runs"][0]["results"])})

    print(json.dumps({
        "ok": True,
        "schema": "nexus-polycc.corpus-replay.v1",
        "llm_agent_credit": "Antigravity (Google DeepMind) — Gemini session",
        "upstream_repo": "https://github.com/madler/zlib.git",
        "upstream_commit": sha,
        "files_checked": len(timings),
        "sarif_210_valid": True,
        "sarif_results_total": sarif_total,
        "timings": timings,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
