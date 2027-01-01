#!/usr/bin/env python3
"""NXH-CON-08: Read-only repository health wizard (<1s, 0 file writes, JSON + SARIF 2.1.0).

Security invariants:
  - Strictly read-only: performs zero file writes, zero subprocess calls, zero script execution.
  - Safe `lstat` symlink and Windows junction/mount-point refusal (`CWE-59`).
  - Safe Windows bare drive-prefix normalization (`C:` -> `C:\\`).
  - Hard walk bounds (`MAX_ENTRIES`, `MAX_DEPTH`, `MAX_OMP_PROBES`) for `<1s` budget (`CWE-400`).
  - SARIF 2.1.0 output uses `tool.driver.name = "nexus-polycc"` and passes `sarif_gate.validate_sarif_210`.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import polycc_driver  # noqa: E402
import sarif_gate  # noqa: E402

MAX_ENTRIES = 4096
MAX_DEPTH = 4
MAX_OMP_PROBES = 16
MAX_PROBE_BYTES = 4096
SLA_BUDGET_MS = 1000.0
_BARE_DRIVE_RE = re.compile(r"^[A-Za-z]:\Z")
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
SKIP_DIRS = frozenset({
    ".git", "node_modules", "target", ".venv", "venv", "dist", "build",
    "__pycache__", ".next", ".cache", "zig-cache", "zig-out", "_build",
})
EXT_TO_ECO: dict[str, str] = {
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hh": "cpp", ".hpp": "cpp",
    ".cu": "cuda", ".cuh": "cuda",
    ".rs": "rust", ".go": "go", ".py": "python",
    ".ts": "js_ts", ".tsx": "js_ts", ".js": "js_ts", ".jsx": "js_ts",
    ".java": "jvm", ".cs": "dotnet", ".zig": "zig",
    ".sv": "hdl", ".v": "hdl", ".vhd": "vhdl", ".vhdl": "vhdl",
}


def _normalize_repo_path(raw: str | Path) -> Path:
    text = str(raw)
    if _BARE_DRIVE_RE.fullmatch(text):
        text = text + "\\"
    return Path(text)


def _lstat_is_symlink_or_reparse(path: str | Path) -> bool:
    """Refuse POSIX symlinks and Windows symlink/junction reparse points using `os.lstat`."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return reparse_tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT)


def _make_sarif_result(rule_id: str, level: str, message: str, uri: str = ".", line: int = 1) -> dict[str, Any]:
    clean_uri = uri.replace("\\", "/") or "."
    if ".." in clean_uri.split("/"):
        clean_uri = "."
    return {
        "ruleId": f"nexus-polycc/{rule_id}",
        "level": level,
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": clean_uri},
                "region": {"startLine": max(1, int(line))},
            }
        }],
    }


def diagnose_repo(repo_dir: str | Path, *, max_entries: int = MAX_ENTRIES, max_depth: int = MAX_DEPTH) -> dict[str, Any]:
    """Perform a `<1s` read-only diagnosis returning JSON + normalized SARIF 2.1.0."""
    t0 = time.perf_counter()
    target = _normalize_repo_path(repo_dir)
    if not target.exists():
        raise ValueError(f"repo_dir does not exist: {repo_dir}")
    if _lstat_is_symlink_or_reparse(target):
        raise ValueError(f"refusing symlink repo_dir: {repo_dir} (CWE-59)")
    root = target.resolve()
    if not root.is_dir():
        raise ValueError(f"repo_dir must be a directory: {repo_dir}")

    ecosystems: set[str] = set()
    ext_counts: dict[str, int] = {}
    has_compile_commands = False
    has_cmake = False
    has_license = False
    has_openmp = False
    symlinks_refused = 0
    files_scanned = 0
    omp_probes = 0
    truncated = False
    findings: list[dict[str, Any]] = []

    queue: collections.deque[tuple[str, str, int]] = collections.deque([(str(root), "", 0)])
    while queue and not truncated:
        cur_str, rel_prefix, depth = queue.popleft()
        sub_dirs: list[tuple[str, str, int]] = []
        file_entries: list[tuple[str, str]] = []
        try:
            with os.scandir(cur_str) as it:
                for ent in it:
                    try:
                        if _lstat_is_symlink_or_reparse(ent.path):
                            symlinks_refused += 1
                            findings.append({
                                "rule_id": "symlink-refused",
                                "level": "warning",
                                "uri": f"{rel_prefix}{ent.name}",
                                "message": f"Skipped symlink/reparse entry '{ent.name}' (CWE-59).",
                            })
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            if depth < max_depth and ent.name not in SKIP_DIRS:
                                child_rel = f"{rel_prefix}{ent.name}/" if rel_prefix else f"{ent.name}/"
                                sub_dirs.append((ent.path, child_rel, depth + 1))
                        else:
                            file_entries.append((ent.name, ent.path))
                    except OSError:
                        symlinks_refused += 1
                        continue
        except OSError:
            continue

        if sub_dirs:
            sub_dirs.sort(key=lambda item: item[0])
            queue.extend(sub_dirs)
        file_entries.sort(key=lambda item: item[0])

        for fname, fpath in file_entries:
            files_scanned += 1
            if files_scanned > max_entries:
                truncated = True
                break
            rel = f"{rel_prefix}{fname}" if rel_prefix else fname
            if depth == 0 and fname.upper().startswith(("LICENSE", "LICENCE", "COPYING")):
                has_license = True
            if fname == "compile_commands.json":
                has_compile_commands = True
            elif fname == "CMakeLists.txt":
                has_cmake = True
            elif fname == "Cargo.toml":
                ecosystems.add("rust")
            elif fname == "go.mod":
                ecosystems.add("go")
            elif fname == "package.json":
                ecosystems.add("js_ts")
            elif fname == "pyproject.toml":
                ecosystems.add("python")

            dot = fname.rfind(".")
            ext = fname[dot:].lower() if dot > 0 else ""
            if ext:
                eco = EXT_TO_ECO.get(ext)
                if eco:
                    ecosystems.add(eco)
                    ext_counts[ext] = ext_counts.get(ext, 0) + 1
                if not has_openmp and omp_probes < MAX_OMP_PROBES and ext in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"):
                    omp_probes += 1
                    try:
                        with open(fpath, "rb") as fh:
                            raw_head = fh.read(MAX_PROBE_BYTES)
                        if b"#pragma omp" in raw_head or b"<omp.h>" in raw_head:
                            has_openmp = True
                            ecosystems.add("openmp")
                    except OSError:
                        pass

    recommended: list[dict[str, Any]] = []
    if "c" in ecosystems or "cpp" in ecosystems:
        recommended.append({
            "profile_id": "polycc-fastcheck-c",
            "dev_check_only": True,
            "default_enabled": False,
            "production_fallback_id": "clang-production",
        })
    if "cuda" in ecosystems:
        cuda_prof = polycc_driver.get_sync_060_profile("cuda-dev-check")
        recommended.append({
            "profile_id": cuda_prof["id"],
            "dev_check_only": True,
            "default_enabled": False,
            "production_fallback_id": cuda_prof["production_fallback_id"],
            "production_compiler_required": cuda_prof["production_compiler_required"],
        })
        findings.append({
            "rule_id": "cuda-dev-check-only",
            "level": "note",
            "uri": ".",
            "message": "CUDA sources detected: use cuda-dev-check strictly for dev-check; release builds require nvcc.",
        })
    if has_openmp:
        omp_prof = polycc_driver.get_sync_060_profile("openmp-c-cpp")
        recommended.append({
            "profile_id": omp_prof["id"],
            "dev_check_only": True,
            "default_enabled": False,
            "production_fallback_id": omp_prof["production_fallback_id"],
            "production_compiler_required": omp_prof["production_compiler_required"],
        })
        findings.append({
            "rule_id": "openmp-dev-check-only",
            "level": "note",
            "uri": ".",
            "message": "OpenMP pragmas detected: use openmp-c-cpp (-fopenmp) for dev-check; release builds require clang/gcc.",
        })
    if ("c" in ecosystems or "cpp" in ecosystems) and not has_compile_commands:
        findings.append({
            "rule_id": "missing-compile-commands",
            "level": "warning",
            "uri": ".",
            "message": "C/C++ sources present without compile_commands.json (generate with CMake/Bear for accurate checks).",
        })
    if not has_license:
        findings.append({
            "rule_id": "missing-license",
            "level": "warning",
            "uri": ".",
            "message": "No root LICENSE/COPYING file detected.",
        })
    if truncated:
        findings.append({
            "rule_id": "scan-truncated",
            "level": "note",
            "uri": ".",
            "message": f"Walk capped at {max_entries} entries to preserve <1s wizard SLA.",
        })

    sarif_results = [
        _make_sarif_result(f["rule_id"], f["level"], f["message"], uri=f["uri"])
        for f in findings[:64]
    ]
    sarif_doc = {
        "version": "2.1.0",
        "$schema": sarif_gate.SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": "nexus-polycc", "version": "0.6.1-sync", "rules": []}},
            "results": sarif_results,
        }],
    }
    sarif_errs = sarif_gate.validate_sarif_210(sarif_doc)
    if sarif_errs:
        raise ValueError("wizard generated invalid SARIF 2.1.0: " + "; ".join(sarif_errs))

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": "nexus.polycc.repo-health-wizard.v1",
        "repo_name": root.name,
        "read_only": True,
        "files_written": 0,
        "duration_ms": duration_ms,
        "within_sla_1s": duration_ms < SLA_BUDGET_MS,
        "files_scanned": files_scanned,
        "scan_truncated": truncated,
        "symlinks_refused": symlinks_refused,
        "ecosystems": sorted(ecosystems),
        "extension_counts": dict(sorted(ext_counts.items())),
        "signals": {
            "compile_commands_present": has_compile_commands,
            "cmake_present": has_cmake,
            "license_present": has_license,
            "openmp_detected": has_openmp,
        },
        "recommended_profiles": recommended,
        "findings": findings,
        "sarif": sarif_doc,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only repository health wizard (JSON + SARIF 2.1.0, 0 writes)")
    ap.add_argument("repo_dir", type=str)
    ap.add_argument("--format", choices=("both", "json", "sarif"), default="both")
    args = ap.parse_args(argv)
    report = diagnose_repo(args.repo_dir)
    if args.format == "sarif":
        print(json.dumps(report["sarif"], indent=2))
    elif args.format == "json":
        slim = {k: v for k, v in report.items() if k != "sarif"}
        print(json.dumps(slim, indent=2))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
