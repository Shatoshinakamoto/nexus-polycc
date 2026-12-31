#!/usr/bin/env python3
"""nexus-polycc Phase 2: Flag & Edition Drift Tracker.

Probes installed production compilers across current and next-generation language
editions (C11/C17/C23/C2y, C++17/C++20/C++23/C++26, Rust 2021/2024/2027, Go,
Node/TypeScript, MSVC when installed) using minimal scratch fixtures inside an
isolated TemporaryDirectory.

Safety invariants:
  - Zero shell=True; fixed argv lists only (CWE-78).
  - Never executes compiled binaries; uses syntax/check/emit-metadata modes only.
  - Per-invocation timeout (15s) and bounded output capture (CWE-400).
  - Honest status per probe: "supported" | "unsupported" | "missing" | "error".
  - Never emits 'FTLC' as nexus-polycc's brand name.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "nexus.polycc.edition-drift.v1"
PROBE_TIMEOUT_SEC = 15
MAX_DIAG_CHARS = 400

C_FIXTURE = (
    "#include <stdint.h>\n"
    "int32_t polycc_probe_add(int32_t a, int32_t b) { return a + b; }\n"
)
C_FREESTANDING_FIXTURE = (
    "typedef unsigned int u32;\n"
    "u32 polycc_freestanding_probe(u32 x) { return x ^ 0x55aa55aaU; }\n"
)
CPP_FIXTURE = (
    "int polycc_cpp_probe(int a, int b) noexcept { return a + b; }\n"
)
RUST_FIXTURE = (
    "pub fn polycc_rust_probe(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n"
)
GO_FIXTURE = (
    "package polyccprobe\n"
    "func Add(a, b int) int { return a + b }\n"
)
TS_FIXTURE = (
    "export function polyccTsProbe(a: number, b: number): number { return a + b; }\n"
)


@dataclass(frozen=True)
class ProbeSpec:
    probe_id: str
    family: str
    binary_candidates: tuple[str, ...]
    edition: str
    baseline: bool
    fixture_name: str
    fixture_text: str
    args_template: tuple[str, ...]


DEFAULT_SPECS: tuple[ProbeSpec, ...] = (
    # C (GCC)
    ProbeSpec("gcc-c11", "gcc", ("gcc",), "c11", True, "probe.c", C_FIXTURE, ("-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gcc-c17", "gcc", ("gcc",), "c17", True, "probe.c", C_FIXTURE, ("-std=c17", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gcc-c23", "gcc", ("gcc",), "c23", False, "probe.c", C_FIXTURE, ("-std=c23", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gcc-c2y", "gcc", ("gcc",), "c2y", False, "probe.c", C_FIXTURE, ("-std=c2y", "-fsyntax-only", "{src}")),
    ProbeSpec("gcc-freestanding", "gcc", ("gcc",), "c11-freestanding", True, "free.c", C_FREESTANDING_FIXTURE, ("-std=c11", "-ffreestanding", "-nostdlib", "-fsyntax-only", "{src}")),
    # C (Clang)
    ProbeSpec("clang-c11", "clang", ("clang",), "c11", True, "probe.c", C_FIXTURE, ("-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clang-c17", "clang", ("clang",), "c17", True, "probe.c", C_FIXTURE, ("-std=c17", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clang-c23", "clang", ("clang",), "c23", False, "probe.c", C_FIXTURE, ("-std=c23", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clang-c2y", "clang", ("clang",), "c2y", False, "probe.c", C_FIXTURE, ("-std=c2y", "-fsyntax-only", "{src}")),
    ProbeSpec("clang-freestanding", "clang", ("clang",), "c11-freestanding", True, "free.c", C_FREESTANDING_FIXTURE, ("-std=c11", "-ffreestanding", "-nostdlib", "-fsyntax-only", "{src}")),
    # C++ (G++ / Clang++)
    ProbeSpec("gxx-cpp17", "g++", ("g++",), "c++17", True, "probe.cpp", CPP_FIXTURE, ("-std=c++17", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gxx-cpp20", "g++", ("g++",), "c++20", True, "probe.cpp", CPP_FIXTURE, ("-std=c++20", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gxx-cpp23", "g++", ("g++",), "c++23", False, "probe.cpp", CPP_FIXTURE, ("-std=c++23", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("gxx-cpp26", "g++", ("g++",), "c++26", False, "probe.cpp", CPP_FIXTURE, ("-std=c++26", "-fsyntax-only", "{src}")),
    ProbeSpec("clangxx-cpp17", "clang++", ("clang++",), "c++17", True, "probe.cpp", CPP_FIXTURE, ("-std=c++17", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clangxx-cpp20", "clang++", ("clang++",), "c++20", True, "probe.cpp", CPP_FIXTURE, ("-std=c++20", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clangxx-cpp23", "clang++", ("clang++",), "c++23", False, "probe.cpp", CPP_FIXTURE, ("-std=c++23", "-fsyntax-only", "-Wall", "-Wextra", "{src}")),
    ProbeSpec("clangxx-cpp26", "clang++", ("clang++",), "c++26", False, "probe.cpp", CPP_FIXTURE, ("-std=c++26", "-fsyntax-only", "{src}")),
    # MSVC (if installed on Windows host)
    ProbeSpec("msvc-c17", "msvc", ("cl.exe", "cl"), "c17", True, "probe.c", C_FIXTURE, ("/nologo", "/Zs", "/std:c17", "{src}")),
    ProbeSpec("msvc-cpp20", "msvc", ("cl.exe", "cl"), "c++20", True, "probe.cpp", CPP_FIXTURE, ("/nologo", "/Zs", "/std:c++20", "{src}")),
    ProbeSpec("msvc-cpp-latest", "msvc", ("cl.exe", "cl"), "c++latest", False, "probe.cpp", CPP_FIXTURE, ("/nologo", "/Zs", "/std:c++latest", "{src}")),
    # Rust
    ProbeSpec("rustc-2021", "rustc", ("rustc",), "rust-2021", True, "probe.rs", RUST_FIXTURE, ("--edition=2021", "--crate-type=lib", "--emit=metadata", "-D", "warnings", "-o", "{out}", "{src}")),
    ProbeSpec("rustc-2024", "rustc", ("rustc",), "rust-2024", False, "probe.rs", RUST_FIXTURE, ("--edition=2024", "--crate-type=lib", "--emit=metadata", "-D", "warnings", "-o", "{out}", "{src}")),
    ProbeSpec("rustc-2027", "rustc", ("rustc",), "rust-2027", False, "probe.rs", RUST_FIXTURE, ("--edition=2027", "--crate-type=lib", "--emit=metadata", "-o", "{out}", "{src}")),
    # Go
    ProbeSpec("go-vet", "go", ("go",), "go-default", True, "probe.go", GO_FIXTURE, ("vet", "{src}")),
    # Node TypeScript syntax check (Node 22.6+/24+ type-stripping)
    ProbeSpec("node-ts-strip", "node", ("node",), "ts-strip", False, "probe.mts", TS_FIXTURE, ("--check", "{src}")),
)


@dataclass
class ProbeResult:
    probe_id: str
    family: str
    edition: str
    baseline: bool
    binary: str | None
    status: str  # "supported" | "unsupported" | "missing" | "error"
    exit_code: int | None
    detail: str


RunnerFn = Callable[[list[str]], tuple[int, str]]
WhichFn = Callable[[str], str | None]


def _default_runner(argv: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=PROBE_TIMEOUT_SEC,
        check=False,
    )
    msg = (proc.stderr or proc.stdout or "").strip().replace("\r\n", " ")
    return proc.returncode, msg[:MAX_DIAG_CHARS]


def _classify_failure(detail: str) -> str:
    low = detail.lower()
    flag_markers = (
        "unrecognized command",
        "invalid value",
        "unsupported",
        "unknown option",
        "unknown argument",
        "not yet supported",
        "edition",
        "invalid standard",
        "bad option",
        "err_unknown",
        "unexpected token",
        "missing initializer",
        "d9002",
    )
    if any(m in low for m in flag_markers):
        return "unsupported"
    return "error"


def run_edition_drift(
    specs: tuple[ProbeSpec, ...] = DEFAULT_SPECS,
    which_fn: WhichFn = shutil.which,
    runner_fn: RunnerFn = _default_runner,
) -> dict[str, Any]:
    results: list[ProbeResult] = []
    with tempfile.TemporaryDirectory(prefix="polycc-drift-") as tmp:
        tmp_dir = Path(tmp)
        for spec in specs:
            binary: str | None = None
            for cand in spec.binary_candidates:
                found = which_fn(cand)
                if found:
                    binary = found
                    break
            if binary is None:
                results.append(
                    ProbeResult(
                        probe_id=spec.probe_id,
                        family=spec.family,
                        edition=spec.edition,
                        baseline=spec.baseline,
                        binary=None,
                        status="missing",
                        exit_code=None,
                        detail="binary not found on PATH",
                    )
                )
                continue

            src = tmp_dir / spec.fixture_name
            src.write_text(spec.fixture_text, encoding="utf-8")
            out = tmp_dir / f"{spec.probe_id}.rmeta"
            argv = [binary] + [
                arg.replace("{src}", str(src)).replace("{out}", str(out))
                for arg in spec.args_template
            ]
            try:
                rc, detail = runner_fn(argv)
            except subprocess.TimeoutExpired:
                results.append(
                    ProbeResult(
                        probe_id=spec.probe_id,
                        family=spec.family,
                        edition=spec.edition,
                        baseline=spec.baseline,
                        binary=binary,
                        status="error",
                        exit_code=None,
                        detail=f"probe timed out after {PROBE_TIMEOUT_SEC}s",
                    )
                )
                continue

            if rc == 0:
                status = "supported"
            else:
                status = _classify_failure(detail)
            results.append(
                ProbeResult(
                    probe_id=spec.probe_id,
                    family=spec.family,
                    edition=spec.edition,
                    baseline=spec.baseline,
                    binary=binary,
                    status=status,
                    exit_code=rc,
                    detail=detail,
                )
            )

    summary = {"supported": 0, "unsupported": 0, "missing": 0, "error": 0}
    baseline_regressions: list[str] = []
    drift_flags: list[str] = []
    for r in results:
        summary[r.status] += 1
        if r.baseline and r.status in ("unsupported", "error"):
            baseline_regressions.append(r.probe_id)
        if not r.baseline and r.status == "unsupported":
            drift_flags.append(f"{r.probe_id}:{r.edition}:unsupported")

    return {
        "schema": SCHEMA_VERSION,
        "project": "nexus-polycc",
        "summary": summary,
        "baseline_regressions": baseline_regressions,
        "drift_flags": drift_flags,
        "results": [asdict(r) for r in results],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="nexus-polycc flag & edition drift tracker")
    parser.add_argument(
        "--fail-on-baseline-regression",
        action="store_true",
        help="Exit non-zero if any installed compiler fails its baseline edition probe.",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON report path.")
    args = parser.parse_args(argv)

    report = run_edition_drift()
    encoded = json.dumps(report, indent=2)
    if args.output is not None:
        args.output.write_text(encoded + "\n", encoding="utf-8")
    else:
        print(encoded)
    if args.fail_on_baseline_regression and report["baseline_regressions"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
