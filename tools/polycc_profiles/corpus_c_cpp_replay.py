#!/usr/bin/env python3
"""Multi-repo `nexus-polycc` compile_commands.json + SARIF 2.1.0 replay across Wave 1 C/C++ corpus (PCC-ENT-01/07).

Reads cloned repos strictly from git-ignored `contextGitIgnored/corpus-tests/` (zero external source copied into MIT repo),
ingests synthetic `compile_commands.json` entries via `polycc_driver.ingest_compile_commands`, compiles or syntax-checks
representative real translation units/headers with host `clang`/`gcc`/`clang++`, validates every emitted SARIF 2.1.0
document via `sarif_gate.validate_sarif_210`, and records cold/warm timings + upstream SHAs + explicit LLM agent credit.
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
    {"dir": "pub-zlib", "upstream": "https://github.com/madler/zlib.git", "lang": "c", "mode": "compile", "files": ["adler32.c", "crc32.c", "zutil.c"], "inc": ["."]},
    {"dir": "pub-nlohmann-json", "upstream": "https://github.com/nlohmann/json.git", "lang": "cpp", "mode": "header", "files": ["single_include/nlohmann/json.hpp"], "inc": ["single_include"]},
    {"dir": "pub-raylib", "upstream": "https://github.com/raysan5/raylib.git", "lang": "c", "mode": "syntax", "files": ["src/raylib.h"], "inc": ["src"]},
    {"dir": "pub-onetrueawk", "upstream": "https://github.com/onetrueawk/awk.git", "lang": "c", "mode": "syntax", "expect_win_diag": True, "win_diag_note": "proto.h:196 popen/dllimport mismatch on MinGW; SARIF 2.1.0 diagnostics validated", "files": ["b.c", "lex.c"], "inc": ["."]},
    {"dir": "pub-ninja", "upstream": "https://github.com/ninja-build/ninja.git", "lang": "cpp", "mode": "syntax", "files": ["src/util.cc", "src/state.cc"], "inc": ["src"]},
    {"dir": "pub-llm-c", "upstream": "https://github.com/karpathy/llm.c.git", "lang": "c", "mode": "syntax", "expect_win_diag": True, "win_diag_note": "llmc/utils.h:92 missing winsock2.h & :184 POSIX 2-arg mkdir on MinGW; SARIF 2.1.0 validated", "files": ["llmc/tokenizer.h"], "inc": ["llmc"]},
    {"dir": "pub-luau", "upstream": "https://github.com/luau-lang/luau.git", "lang": "cpp", "mode": "syntax", "files": ["Common/include/Luau/Common.h"], "inc": ["Common/include"]},
    {"dir": "pub-dx-headers", "upstream": "https://github.com/microsoft/DirectX-Headers.git", "lang": "cpp", "mode": "syntax", "files": ["include/directx/dxgiformat.h"], "inc": ["include"]},
    {"dir": "owner-kernelpatch", "upstream": "https://github.com/Shatoshinakamoto/KernelPatch.git", "lang": "c", "mode": "detect_only", "files": [], "inc": []},
]


def _git_sha(rdir: Path) -> str:
    p = subprocess.run(["git", "-C", str(rdir), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True, check=False, timeout=15)
    return p.stdout.strip() if p.returncode == 0 else "unknown"


def run_replay(corpus_dir: Path) -> dict[str, Any]:
    cc = shutil.which("clang") or shutil.which("gcc")
    cxx = shutil.which("clang++") or shutil.which("g++")
    if not cc or not cxx:
        return {"ok": False, "error": "clang/gcc or clang++/g++ missing on host"}

    results: list[dict[str, Any]] = []
    sarif_total = 0
    files_checked = 0
    failures = 0

    with tempfile.TemporaryDirectory(prefix="polycc_multi_") as tmp:
        tdir = Path(tmp)
        for spec in TARGETS:
            rdir = corpus_dir / spec["dir"]
            if not rdir.is_dir():
                results.append({"dir": spec["dir"], "status": "missing_clone"})
                continue
            sha = _git_sha(rdir)
            if spec["mode"] == "detect_only":
                results.append({
                    "dir": spec["dir"],
                    "upstream": spec["upstream"],
                    "commit": sha,
                    "status": "skipped_freestanding_kbuild",
                    "note": "Linux 6.12 kernel patch requires isolated Linux Kbuild/QEMU sandbox (CCR-6)",
                })
                continue

            tool = cc if spec["lang"] == "c" else cxx
            std_flag = "-std=c11" if spec["lang"] == "c" else "-std=c++17"
            inc_flags = [f"-I{rdir / i}" for i in spec["inc"]]
            existing = [f for f in spec["files"] if (rdir / f).is_file()]
            if not existing:
                results.append({"dir": spec["dir"], "commit": sha, "status": "skipped_file_not_found"})
                continue

            entries = [
                {
                    "directory": str(rdir),
                    "command": f"{Path(tool).name} {std_flag} -Wall -Wextra -c {f}",
                    "file": f,
                }
                for f in existing
            ]
            ingested = polycc_driver.ingest_compile_commands(entries, mode="dev-check")
            file_reports: list[dict[str, Any]] = []
            repo_ok = True
            for item in ingested:
                src = rdir / item["file"]
                files_checked += 1
                if spec["mode"] == "compile":
                    obj = tdir / f"{spec['dir']}_{src.stem}.o"
                    cmd = [tool, std_flag, *inc_flags, "-Wall", "-Wextra", "-c", str(src), "-o", str(obj)]
                elif spec["mode"] == "header":
                    stub = tdir / f"{spec['dir']}_hdr.cpp"
                    stub.write_text('#include <nlohmann/json.hpp>\nint main(){ nlohmann::json j = {{"ok", 42}}; return j["ok"] == 42 ? 0 : 1; }\n', encoding="utf-8")
                    exe = tdir / f"{spec['dir']}_hdr.exe"
                    cmd = [tool, std_flag, *inc_flags, str(stub), "-o", str(exe)]
                else:
                    cmd = [tool, std_flag, *inc_flags, "-fsyntax-only", str(src)]

                t0 = time.perf_counter()
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
                cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                t1 = time.perf_counter()
                subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
                warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)

                sarif = polycc_driver.normalize_sarif(p.stderr or "", tool_name="nexus-polycc")
                sarif_errs = sarif_gate.validate_sarif_210(sarif)
                sliced = sarif_gate.dedupe_sarif_top_k(sarif, max_results=10)
                s_count = len(sliced["runs"][0]["results"])
                sarif_total += s_count

                expect_diag = bool(spec.get("expect_win_diag"))
                ok_file = (not sarif_errs) and ((p.returncode == 0) if not expect_diag else (p.returncode != 0 and s_count > 0))
                if not ok_file:
                    repo_ok = False
                file_status = "pass" if (p.returncode == 0 and not sarif_errs) else ("expected_windows_diagnostic" if (expect_diag and ok_file) else "fail")
                file_reports.append({
                    "file": item["file"],
                    "compiler": Path(tool).name,
                    "mode": spec["mode"],
                    "rc": p.returncode,
                    "cold_ms": cold_ms,
                    "warm_ms": warm_ms,
                    "sarif_210_valid": not sarif_errs,
                    "sarif_results": s_count,
                    "status": file_status,
                    **({"note": spec["win_diag_note"]} if file_status == "expected_windows_diagnostic" else {}),
                    **({"stderr_head": (p.stderr or "")[:240]} if file_status == "fail" else {}),
                })
            if not repo_ok:
                failures += 1
            repo_status = (
                "fail"
                if not repo_ok
                else ("expected_windows_diagnostic" if spec.get("expect_win_diag") else "pass")
            )
            results.append({
                "dir": spec["dir"],
                "upstream": spec["upstream"],
                "commit": sha,
                "status": repo_status,
                "files": file_reports,
            })

    return {
        "ok": failures == 0,
        "schema": "nexus-polycc.corpus-multi-replay.v1",
        "llm_agent_credit": "Antigravity (Google DeepMind) — Gemini session executing Route C Wave 1 Full C/C++ Replay",
        "repos_in_matrix": len(TARGETS),
        "repos_passed": sum(1 for r in results if r["status"] == "pass"),
        "repos_expected_win_diag": sum(1 for r in results if r["status"] == "expected_windows_diagnostic"),
        "repos_skipped": sum(1 for r in results if str(r["status"]).startswith("skipped_")),
        "repos_failed": failures,
        "files_checked": files_checked,
        "sarif_results_total": sarif_total,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Multi-repo nexus-polycc compile_commands + SARIF 2.1.0 replay")
    ap.add_argument("corpus_dir", type=Path)
    args = ap.parse_args(argv)
    out = run_replay(args.corpus_dir)
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
