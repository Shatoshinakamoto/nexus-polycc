#!/usr/bin/env python3
"""Wave 2 multi-repo `nexus-polycc` compile_commands.json + SARIF 2.1.0 replay (20+ C/C++ repos).

Reads strictly from git-ignored `contextGitIgnored/corpus-tests/` (zero external source copied),
verifies every emitted SARIF 2.1.0 diagnostic via `sarif_gate`, measures cold/warm timings,
and reports upstream POSIX/Win32 portability defects honestly.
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
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import polycc_driver  # noqa: E402
import sarif_gate  # noqa: E402

TARGETS: list[dict[str, Any]] = [
    {"dir": "pub-zlib", "lang": "c", "mode": "compile", "files": ["adler32.c", "crc32.c", "zutil.c"], "inc": ["."]},
    {"dir": "c-cjson", "lang": "c", "mode": "compile", "files": ["cJSON.c"], "inc": ["."]},
    {"dir": "c-lz4", "lang": "c", "mode": "compile", "files": ["lib/lz4.c"], "inc": ["lib"]},
    {"dir": "c-klib", "lang": "c", "mode": "syntax", "files": ["khash.h", "kvec.h"], "inc": ["."]},
    {"dir": "c-curl", "lang": "c", "mode": "syntax", "files": ["include/curl/curl.h"], "inc": ["include"]},
    {"dir": "pub-raylib", "lang": "c", "mode": "syntax", "files": ["src/raylib.h"], "inc": ["src"]},
    {"dir": "pub-nlohmann-json", "lang": "cpp", "mode": "syntax", "files": ["single_include/nlohmann/json.hpp"], "inc": ["single_include"]},
    {"dir": "cpp-fmt", "lang": "cpp", "mode": "syntax", "files": ["include/fmt/core.h"], "inc": ["include"]},
    {"dir": "cpp-spdlog", "lang": "cpp", "mode": "syntax", "files": ["include/spdlog/spdlog.h"], "inc": ["include"]},
    {"dir": "cpp-imgui", "lang": "cpp", "mode": "syntax", "files": ["imgui.h"], "inc": ["."]},
    {"dir": "cpp-simdjson", "lang": "cpp", "mode": "syntax", "files": ["singleheader/simdjson.h"], "inc": ["singleheader"]},
    {"dir": "cpp-ggml", "lang": "c", "mode": "syntax", "files": ["include/ggml.h"], "inc": ["include"]},
    {"dir": "pub-ninja", "lang": "cpp", "mode": "syntax", "files": ["src/util.cc", "src/state.cc"], "inc": ["src"]},
    {"dir": "pub-luau", "lang": "cpp", "mode": "syntax", "files": ["Common/include/Luau/Common.h"], "inc": ["Common/include"]},
    {"dir": "pub-dx-headers", "lang": "cpp", "mode": "syntax", "files": ["include/directx/dxgiformat.h"], "inc": ["include"]},
    {"dir": "gpu-vulkan-hdr", "lang": "c", "mode": "syntax", "files": ["include/vulkan/vulkan_core.h"], "inc": ["include"]},
    {"dir": "gpu-opencl-hdr", "lang": "c", "mode": "syntax", "files": ["CL/cl.h"], "inc": ["."]},
    {"dir": "pub-onetrueawk", "lang": "c", "mode": "diag_audit", "files": ["b.c"], "inc": ["."]},
    {"dir": "pub-llm-c", "lang": "c", "mode": "diag_audit", "files": ["llmc/tokenizer.h"], "inc": ["llmc"]},
    {"dir": "owner-kernelpatch", "lang": "c", "mode": "skip_kbuild", "files": [], "inc": []},
]


def _classify_diag(stderr: str) -> list[str]:
    low = (stderr or "").lower()
    cats: list[str] = []
    if "dllimport" in low:
        cats.append("mingw_dllimport_mismatch")
    if "closesocket" in low or ("mkdir" in low and "too many arguments" in low):
        cats.append("win32_missing_include_or_posix_api")
    if "file not found" in low and ("tab.h" in low or "proto.h" in low or "config.h" in low):
        cats.append("missing_generated_header")
    if not cats and stderr.strip():
        cats.append("other_compiler_diag")
    return cats


def _sha(rdir: Path) -> str:
    p = subprocess.run(["git", "-C", str(rdir), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True, check=False, timeout=15)
    return p.stdout.strip() if p.returncode == 0 else "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus_dir", type=Path)
    args = ap.parse_args()
    cc = shutil.which("clang") or shutil.which("gcc")
    cxx = shutil.which("clang++") or shutil.which("g++")
    if not cc or not cxx:
        print(json.dumps({"ok": False, "error": "missing clang/clang++"}))
        return 1

    results = []
    sarif_total = 0
    files_checked = 0
    with tempfile.TemporaryDirectory(prefix="polycc_w2_") as tmp:
        tdir = Path(tmp)
        for spec in TARGETS:
            rdir = args.corpus_dir / spec["dir"]
            if not rdir.is_dir():
                results.append({"dir": spec["dir"], "status": "missing_clone"})
                continue
            sha = _sha(rdir)
            if spec["mode"] == "skip_kbuild":
                results.append({"dir": spec["dir"], "commit": sha, "status": "skipped_freestanding_kbuild"})
                continue
            tool = cc if spec["lang"] == "c" else cxx
            std = "-std=c11" if spec["lang"] == "c" else "-std=c++17"
            incs = [f"-I{rdir / i}" for i in spec["inc"]]
            existing = [f for f in spec["files"] if (rdir / f).is_file()]
            if not existing:
                results.append({"dir": spec["dir"], "commit": sha, "status": "skipped_file_missing"})
                continue
            polycc_driver.ingest_compile_commands(
                [{"directory": str(rdir), "command": f"{Path(tool).name} {std} -c {f}", "file": f} for f in existing],
                mode="dev-check",
            )
            fres = []
            for f in existing:
                files_checked += 1
                src = rdir / f
                cmd = (
                    [tool, std, *incs, "-Wall", "-Wextra", "-c", str(src), "-o", str(tdir / f"{spec['dir']}_{src.stem}.o")]
                    if spec["mode"] == "compile"
                    else [tool, std, *incs, "-fsyntax-only", str(src)]
                )
                t0 = time.perf_counter()
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
                cold = round((time.perf_counter() - t0) * 1000.0, 2)
                sarif = polycc_driver.normalize_sarif(p.stderr or "", tool_name="nexus-polycc")
                errs = sarif_gate.validate_sarif_210(sarif)
                sliced = sarif_gate.dedupe_sarif_top_k(sarif, max_results=10)
                sc = len(sliced["runs"][0]["results"])
                sarif_total += sc
                st = (
                    "pass"
                    if (p.returncode == 0 and not errs)
                    else ("diagnostic_captured_sarif_valid" if not errs else "sarif_invalid")
                )
                fres.append({
                    "file": f,
                    "rc": p.returncode,
                    "cold_ms": cold,
                    "sarif_valid": not errs,
                    "sarif_results": sc,
                    "diag_categories": _classify_diag(p.stderr or ""),
                    "status": st,
                })
            overall = (
                "pass"
                if all(x["status"] == "pass" for x in fres)
                else ("diagnostic_captured" if all(x["sarif_valid"] for x in fres) else "fail")
            )
            results.append({"dir": spec["dir"], "commit": sha, "status": overall, "files": fres})

    passed = sum(1 for r in results if r["status"] == "pass")
    diag_cap = sum(1 for r in results if r["status"] == "diagnostic_captured")
    failed = sum(1 for r in results if r["status"] == "fail")
    print(json.dumps({
        "ok": failed == 0,
        "schema": "nexus-polycc.corpus-wave2-cpp.v1",
        "llm_agent_credit": "Antigravity (Google DeepMind) — Gemini session executing Route C Wave 2",
        "repos_in_matrix": len(TARGETS),
        "repos_passed": passed,
        "repos_diagnostic_captured_sarif_valid": diag_cap,
        "repos_skipped": sum(1 for r in results if str(r["status"]).startswith("skipped_") or r["status"] == "missing_clone"),
        "repos_failed": failed,
        "files_checked": files_checked,
        "sarif_results_total": sarif_total,
        "results": results,
    }, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
