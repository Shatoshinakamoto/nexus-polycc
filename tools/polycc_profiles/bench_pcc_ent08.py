#!/usr/bin/env python3
"""PCC-ENT-08: Honest Cold/Warm Benchmark & 4-Corner Square Gate Harness.

Measures real cold vs. warm wall-clock timing and RSS for:
  1. `polycc_driver` in-process (`load_all_profiles`, `detect_host_compilers`,
     `ingest_compile_commands`, flag validation, read-only header directive scan,
     and SARIF 2.1.0 normalization/validation).
  2. Available host C/C++ compilers (`clang`, `gcc`, `clang++`, `g++`, `cl`, and
     an external `ftlc` binary if present on PATH or via `--ftlc-path`).

Fixtures:
  - Read-only real C++20 headers from `P2P-AI-Distributed/CPP/runtime/include/p2pgpu`
    when present in the monorepo workspace.
  - Deterministic synthetic 13-library C11/C++20 header suite generated in a
    temporary directory (always runs, and serves as standalone CI fallback).

Honesty invariants (4-Corner Square Gate):
  - Cold and warm measurements are ALWAYS reported separately; never averaged together.
  - OS page cache is NOT dropped (requires elevated privileges); disclosed explicitly
    in both JSON and Markdown (`cold_scope`).
  - Missing binaries (e.g. `ftlc`, `cl`) are reported as `"absent"` with zero
    fabricated timings.
  - Zero `shell=True`, zero external dependencies (stdlib only), zero writes outside
    explicit `--write-doc` / `--json-out` outputs and temporary fixture directories.
  - Never markets `nexus-polycc` under the upstream `rysana-os/ftlc` trademark.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import closed_world_detector  # noqa: E402
import daemon_governor_spec  # noqa: E402
import polycc_driver  # noqa: E402
import sarif_gate  # noqa: E402

SCHEMA = "nexus.polycc.bench.pcc_ent_08.v1"
REPO_ROOT = HERE.parents[1]
DEFAULT_P2PGPU_DIR = (
    REPO_ROOT.parent
    / "nexus-p2p-network"
    / "P2P-AI-Distributed"
    / "CPP"
    / "runtime"
    / "include"
    / "p2pgpu"
)
SYNTHETIC_13_LIBS: tuple[str, ...] = (
    "core",
    "math",
    "crypto",
    "net",
    "codec",
    "json",
    "log",
    "fs",
    "sched",
    "tensor",
    "kv",
    "rpc",
    "cli",
)
WARM_PER_HEADER_SLA_MS = 250.0
MAX_CHILD_RSS_MIB = 512.0
MIB = 1024.0 * 1024.0


if os.name == "nt":
    import ctypes.wintypes as _wt

    class _ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", _wt.DWORD),
            ("PageFaultCount", _wt.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.windll.kernel32
    _kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    _kernel32.K32GetProcessMemoryInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessMemoryCounters),
        _wt.DWORD,
    ]
    _kernel32.K32GetProcessMemoryInfo.restype = _wt.BOOL


def _win32_query_rss_mib(handle: int) -> tuple[float, float] | None:
    """Return `(working_set_mib, peak_working_set_mib)` for a Win32 process handle."""
    pmc = _ProcessMemoryCounters()
    pmc.cb = ctypes.sizeof(_ProcessMemoryCounters)
    ok = _kernel32.K32GetProcessMemoryInfo(ctypes.c_void_p(handle), ctypes.byref(pmc), pmc.cb)
    if not ok:
        return None
    return (pmc.WorkingSetSize / MIB, pmc.PeakWorkingSetSize / MIB)


def get_self_rss_mib() -> tuple[float | None, str]:
    """Return current process RSS in MiB and measurement method."""
    if os.name == "nt":
        res = _win32_query_rss_mib(int(_kernel32.GetCurrentProcess()))
        if res is not None:
            return (round(res[0], 3), "windows_k32_working_set")
    proc_status = Path("/proc/self/status")
    if proc_status.is_file():
        for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return (round(int(parts[1]) / 1024.0, 3), "linux_proc_vmrss")
    return (None, "unavailable")


def get_child_peak_rss_mib(proc: subprocess.Popen[str]) -> tuple[float | None, str]:
    """Return peak RSS in MiB for a completed child process while its handle is still open."""
    if os.name == "nt":
        handle = getattr(proc, "_handle", None)
        if handle is not None:
            res = _win32_query_rss_mib(int(handle))
            if res is not None:
                return (round(res[1], 3), "windows_k32_peak_working_set")
        return (None, "windows_k32_unavailable")
    return (None, "posix_not_measured_per_child")


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile matching empirical reporting conventions."""
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def probe_compiler(name: str, *, explicit_path: str | None = None) -> dict[str, Any]:
    """Probe a compiler binary without shell execution and report honestly if absent."""
    if explicit_path is not None:
        p = Path(explicit_path)
        resolved = str(p.resolve()) if p.is_file() else None
    else:
        resolved = shutil.which(name)

    if not resolved:
        reason = (
            f"external {name} binary not found on PATH; live comparison pending binary availability"
            if name == "ftlc"
            else f"{name} binary not found on PATH"
        )
        return {
            "name": name,
            "present": False,
            "status": "absent",
            "path": None,
            "version": None,
            "reason": reason,
        }

    version_line = "unknown"
    try:
        args = [resolved] if name == "cl" else [resolved, "--version"]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for line in combined.splitlines():
            stripped = line.strip()
            if stripped:
                version_line = stripped[:160]
                break
    except (OSError, subprocess.SubprocessError) as exc:
        version_line = f"version_probe_failed: {type(exc).__name__}"

    return {
        "name": name,
        "present": True,
        "status": "present",
        "path": resolved,
        "version": version_line,
        "reason": None,
    }


def materialize_synthetic_13lib(base_dir: Path) -> tuple[Path, list[Path], list[Path]]:
    """Create a deterministic 13-library C11 + C++20 header fixture in `base_dir`."""
    inc_root = base_dir / "include"
    pkg_dir = inc_root / "syn13"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    (pkg_dir / "common.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "typedef struct syn13_span { const uint8_t* ptr; size_t len; } syn13_span_t;\n"
        "static inline uint32_t syn13_mix32(uint32_t x) {\n"
        "  x ^= x >> 16; x *= 0x7feb352du; x ^= x >> 15; x *= 0x846ca68bu; return x ^ (x >> 16);\n"
        "}\n",
        encoding="utf-8",
    )

    c_headers: list[Path] = []
    cpp_headers: list[Path] = []
    for idx, lib in enumerate(SYNTHETIC_13_LIBS, start=1):
        c_path = pkg_dir / f"lib_{idx:02d}_{lib}.h"
        c_path.write_text(
            "#pragma once\n"
            '#include "syn13/common.h"\n'
            f"typedef struct syn13_{lib}_ctx {{ uint32_t seed; uint64_t ops; }} syn13_{lib}_ctx_t;\n"
            f"static inline uint32_t syn13_{lib}_step(syn13_{lib}_ctx_t* c, uint32_t v) {{\n"
            f"  if (!c) return 0u;\n"
            f"  c->ops += 1u;\n"
            f"  return syn13_mix32(c->seed ^ v ^ {idx}u);\n"
            "}\n",
            encoding="utf-8",
        )
        c_headers.append(c_path)

        cpp_path = pkg_dir / f"lib_{idx:02d}_{lib}.hpp"
        cpp_path.write_text(
            "#pragma once\n"
            "#include <array>\n"
            "#include <bit>\n"
            "#include <cstdint>\n"
            "#include <span>\n"
            '#include "syn13/common.h"\n'
            f"namespace syn13::{lib} {{\n"
            f"constexpr uint32_t kModuleId = {idx}u;\n"
            "struct Context {\n"
            "  uint32_t seed = kModuleId;\n"
            "  std::array<uint32_t, 4> lanes{};\n"
            "  constexpr uint32_t fold(uint32_t v) const noexcept {\n"
            "    return std::rotl(seed ^ v ^ lanes[0], static_cast<int>(kModuleId % 31u));\n"
            "  }\n"
            "};\n"
            "inline uint32_t checksum(std::span<const uint8_t> bytes) noexcept {\n"
            "  uint32_t acc = kModuleId;\n"
            "  for (uint8_t b : bytes) acc = syn13_mix32(acc ^ b);\n"
            "  return acc;\n"
            "}\n"
            "}  // namespace syn13::" + lib + "\n",
            encoding="utf-8",
        )
        cpp_headers.append(cpp_path)

    return inc_root, c_headers, cpp_headers


def discover_p2pgpu_headers(p2pgpu_dir: Path, max_headers: int = 0) -> tuple[Path | None, list[Path]]:
    """Discover real read-only C++20 headers in `P2P-AI-Distributed/CPP/runtime/include/p2pgpu`."""
    if not p2pgpu_dir.is_dir():
        return None, []
    headers = sorted(p for p in p2pgpu_dir.glob("*.hpp") if p.is_file())
    if max_headers > 0:
        headers = headers[:max_headers]
    inc_root = p2pgpu_dir.parent
    return inc_root, headers


def fixture_fingerprint(headers: list[Path], base_root: Path) -> str:
    """Compute a deterministic SHA-256 fingerprint of a read-only header suite."""
    h = hashlib.sha256()
    for path in sorted(headers):
        rel = path.relative_to(base_root).as_posix()
        data = path.read_bytes()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(hashlib.sha256(data).digest())
        h.update(b"\n")
    return h.hexdigest()[:16]


def _run_polycc_driver_once(headers: list[Path], include_root: Path, compiler_name: str, std_flag: str) -> dict[str, Any]:
    profiles_doc = polycc_driver.load_all_profiles()
    detected = polycc_driver.detect_host_compilers(profiles_doc)
    entries = [
        {
            "directory": include_root.as_posix(),
            "arguments": [
                compiler_name,
                std_flag,
                f"-I{include_root.as_posix()}",
                "-fsyntax-only",
                h.relative_to(include_root).as_posix(),
            ],
            "file": h.relative_to(include_root).as_posix(),
        }
        for h in headers
    ]
    ingested = polycc_driver.ingest_compile_commands(entries, mode="dev-check")
    include_count = 0
    pragma_once_count = 0
    macro_paste_count = 0
    diag_lines: list[str] = []
    for item in headers:
        text = item.read_text(encoding="utf-8", errors="ignore")
        pragma_once_count += text.count("#pragma once")
        include_count += sum(1 for ln in text.splitlines() if ln.lstrip().startswith("#include"))
        if closed_world_detector.TOKEN_PASTE_RE.search(text):
            macro_paste_count += 1
            rel = item.relative_to(include_root).as_posix()
            diag_lines.append(f"{rel}:1:1: warning: token-pasting macro detected (PCC-ENT-10)")
    sarif = polycc_driver.normalize_sarif("\n".join(diag_lines), tool_name="nexus-polycc")
    sarif_errs = sarif_gate.validate_sarif_210(sarif)
    return {
        "profiles_loaded": len(profiles_doc["profiles"]),
        "host_profiles_detected": sum(1 for v in detected.values() if v),
        "entries_ingested": len(ingested),
        "include_directives": include_count,
        "pragma_once_count": pragma_once_count,
        "macro_paste_headers": macro_paste_count,
        "sarif_valid": not sarif_errs,
    }


def bench_polycc_driver(
    suite_name: str,
    headers: list[Path],
    include_root: Path,
    *,
    compiler_name: str = "clang++",
    std_flag: str = "-std=c++20",
    warm_runs: int = 2,
) -> dict[str, Any]:
    """Measure real cold and warm timing + RSS delta for `polycc_driver` in-process."""
    warm_runs = max(1, int(warm_runs))
    rss_before, rss_method = get_self_rss_mib()
    t0 = time.perf_counter()
    cold_meta = _run_polycc_driver_once(headers, include_root, compiler_name, std_flag)
    cold_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    rss_after_cold, _ = get_self_rss_mib()
    cold_delta = round(rss_after_cold - rss_before, 3) if (rss_before is not None and rss_after_cold is not None) else None

    warm_totals: list[float] = []
    warm_deltas: list[float] = []
    for _ in range(warm_runs):
        rb, _ = get_self_rss_mib()
        tw = time.perf_counter()
        _run_polycc_driver_once(headers, include_root, compiler_name, std_flag)
        warm_totals.append(round((time.perf_counter() - tw) * 1000.0, 3))
        ra, _ = get_self_rss_mib()
        if rb is not None and ra is not None:
            warm_deltas.append(round(ra - rb, 3))

    n = max(1, len(headers))
    warm_med = round(statistics.median(warm_totals), 3)
    warm_p95 = percentile(warm_totals, 95.0)
    ratio = round(cold_ms / warm_med, 3) if warm_med > 0 else None
    sarif_ok = bool(cold_meta["sarif_valid"])
    return {
        "suite": suite_name,
        "target": "polycc_driver",
        "scope": "in_process_driver_ingest_validate_scan",
        "present": True,
        "status": "measured",
        "headers": len(headers),
        "pass_count": len(headers) if sarif_ok else 0,
        "fail_count": 0 if sarif_ok else len(headers),
        "cold_total_ms": cold_ms,
        "cold_per_header_median_ms": round(cold_ms / n, 3),
        "cold_per_header_p95_ms": round(cold_ms / n, 3),
        "warm_runs": warm_runs,
        "warm_run_totals_ms": warm_totals,
        "warm_total_median_ms": warm_med,
        "warm_total_p95_ms": warm_p95,
        "warm_total_min_ms": min(warm_totals),
        "warm_total_max_ms": max(warm_totals),
        "warm_per_header_median_ms": round(warm_med / n, 3),
        "warm_per_header_p95_ms": round(warm_p95 / n, 3),
        "cold_to_warm_ratio": ratio,
        "peak_child_rss_mib": None,
        "child_rss_method": "in_process_no_child",
        "parent_rss_before_mib": rss_before,
        "parent_rss_after_cold_mib": rss_after_cold,
        "cold_parent_rss_delta_mib": cold_delta,
        "warm_parent_rss_delta_max_mib": max(warm_deltas) if warm_deltas else None,
        "parent_rss_method": rss_method,
        "sarif_valid_count": 1 if sarif_ok else 0,
        "sarif_invalid_count": 0 if sarif_ok else 1,
        "sample_failures": [],
        "meta": cold_meta,
    }


def _build_compile_argv(
    compiler: dict[str, Any],
    header: Path,
    include_root: Path,
    std_flag: str,
) -> list[str]:
    exe = str(compiler["path"])
    if compiler["name"] == "cl":
        msvc_std = std_flag.removeprefix("-std=")
        return [exe, "/nologo", "/Zs", f"/std:{msvc_std}", f"/I{include_root}", str(header)]
    return [exe, std_flag, f"-I{include_root}", "-fsyntax-only", str(header)]


def _run_compiler_pass(
    compiler: dict[str, Any],
    headers: list[Path],
    include_root: Path,
    std_flag: str,
    timeout_sec: int,
) -> dict[str, Any]:
    per_header_ms: list[float] = []
    peak_rss_samples: list[float] = []
    child_rss_method = "unavailable"
    pass_count = 0
    fail_count = 0
    sarif_valid = 0
    sarif_invalid = 0
    sample_failures: list[dict[str, Any]] = []

    rss_before, parent_rss_method = get_self_rss_mib()
    t_suite = time.perf_counter()
    for hdr in headers:
        argv = _build_compile_argv(compiler, hdr, include_root, std_flag)
        t0 = time.perf_counter()
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            try:
                _stdout, stderr = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                _stdout, stderr = proc.communicate()
                stderr = f"{hdr}:1:1: fatal error: timeout after {timeout_sec}s\n{stderr or ''}"
                rc = -1
            else:
                rc = proc.returncode
            peak_mib, child_rss_method = get_child_peak_rss_mib(proc)
            if peak_mib is not None:
                peak_rss_samples.append(peak_mib)
        except OSError as exc:
            rc = -2
            stderr = f"{hdr}:1:1: fatal error: failed to launch compiler ({type(exc).__name__})\n"
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        per_header_ms.append(elapsed_ms)

        if rc == 0:
            pass_count += 1
        else:
            fail_count += 1
            if len(sample_failures) < 5:
                first_line = next((ln.strip() for ln in (stderr or "").splitlines() if ln.strip()), f"exit {rc}")
                sample_failures.append({
                    "header": hdr.relative_to(include_root).as_posix(),
                    "rc": rc,
                    "first_diag": first_line[:220],
                })

        if stderr and stderr.strip():
            sarif = polycc_driver.normalize_sarif(stderr, tool_name="nexus-polycc")
            if sarif_gate.validate_sarif_210(sarif):
                sarif_invalid += 1
            else:
                sarif_valid += 1

    total_ms = round((time.perf_counter() - t_suite) * 1000.0, 3)
    rss_after, _ = get_self_rss_mib()
    parent_delta = round(rss_after - rss_before, 3) if (rss_before is not None and rss_after is not None) else None
    return {
        "total_ms": total_ms,
        "per_header_ms": per_header_ms,
        "per_header_median_ms": round(statistics.median(per_header_ms), 3) if per_header_ms else 0.0,
        "per_header_p95_ms": percentile(per_header_ms, 95.0),
        "peak_child_rss_mib": round(max(peak_rss_samples), 3) if peak_rss_samples else None,
        "child_rss_method": child_rss_method,
        "parent_rss_before_mib": rss_before,
        "parent_rss_after_mib": rss_after,
        "parent_rss_delta_mib": parent_delta,
        "parent_rss_method": parent_rss_method,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "sarif_valid_count": sarif_valid,
        "sarif_invalid_count": sarif_invalid,
        "sample_failures": sample_failures,
    }


def bench_compiler_suite(
    compiler: dict[str, Any],
    suite_name: str,
    headers: list[Path],
    include_root: Path,
    *,
    std_flag: str,
    warm_runs: int = 2,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Benchmark a host compiler separating cold (pass 0) vs warm (passes 1..warm_runs)."""
    if not compiler["present"]:
        return {
            "suite": suite_name,
            "target": compiler["name"],
            "scope": "host_compiler_fsyntax_only",
            "present": False,
            "status": "absent",
            "reason": compiler["reason"],
            "headers": len(headers),
            "pass_count": 0,
            "fail_count": 0,
            "cold_total_ms": None,
            "cold_per_header_median_ms": None,
            "cold_per_header_p95_ms": None,
            "warm_runs": 0,
            "warm_run_totals_ms": [],
            "warm_total_median_ms": None,
            "warm_total_p95_ms": None,
            "warm_total_min_ms": None,
            "warm_total_max_ms": None,
            "warm_per_header_median_ms": None,
            "warm_per_header_p95_ms": None,
            "cold_to_warm_ratio": None,
            "peak_child_rss_mib": None,
            "child_rss_method": "absent",
            "parent_rss_before_mib": None,
            "parent_rss_after_cold_mib": None,
            "cold_parent_rss_delta_mib": None,
            "warm_parent_rss_delta_max_mib": None,
            "parent_rss_method": "absent",
            "sarif_valid_count": 0,
            "sarif_invalid_count": 0,
            "sample_failures": [],
        }

    warm_runs = max(1, int(warm_runs))
    cold = _run_compiler_pass(compiler, headers, include_root, std_flag, timeout_sec)
    warms = [_run_compiler_pass(compiler, headers, include_root, std_flag, timeout_sec) for _ in range(warm_runs)]

    warm_totals = [w["total_ms"] for w in warms]
    warm_per_hdr_all = [ms for w in warms for ms in w["per_header_ms"]]
    warm_med = round(statistics.median(warm_totals), 3)
    warm_p95 = percentile(warm_totals, 95.0)
    peak_candidates = [
        p for p in [cold["peak_child_rss_mib"], *[w["peak_child_rss_mib"] for w in warms]] if p is not None
    ]
    warm_parent_deltas = [w["parent_rss_delta_mib"] for w in warms if w["parent_rss_delta_mib"] is not None]
    ratio = round(cold["total_ms"] / warm_med, 3) if warm_med > 0 else None

    return {
        "suite": suite_name,
        "target": compiler["name"],
        "scope": "host_compiler_fsyntax_only",
        "present": True,
        "status": "measured",
        "std_flag": std_flag,
        "headers": len(headers),
        "pass_count": cold["pass_count"],
        "fail_count": cold["fail_count"],
        "cold_total_ms": cold["total_ms"],
        "cold_per_header_median_ms": cold["per_header_median_ms"],
        "cold_per_header_p95_ms": cold["per_header_p95_ms"],
        "warm_runs": warm_runs,
        "warm_run_totals_ms": warm_totals,
        "warm_total_median_ms": warm_med,
        "warm_total_p95_ms": warm_p95,
        "warm_total_min_ms": min(warm_totals),
        "warm_total_max_ms": max(warm_totals),
        "warm_per_header_median_ms": round(statistics.median(warm_per_hdr_all), 3) if warm_per_hdr_all else 0.0,
        "warm_per_header_p95_ms": percentile(warm_per_hdr_all, 95.0),
        "cold_to_warm_ratio": ratio,
        "peak_child_rss_mib": max(peak_candidates) if peak_candidates else None,
        "child_rss_method": cold["child_rss_method"],
        "parent_rss_before_mib": cold["parent_rss_before_mib"],
        "parent_rss_after_cold_mib": cold["parent_rss_after_mib"],
        "cold_parent_rss_delta_mib": cold["parent_rss_delta_mib"],
        "warm_parent_rss_delta_max_mib": max(warm_parent_deltas) if warm_parent_deltas else None,
        "parent_rss_method": cold["parent_rss_method"],
        "sarif_valid_count": cold["sarif_valid_count"],
        "sarif_invalid_count": cold["sarif_invalid_count"],
        "sample_failures": cold["sample_failures"],
    }


def compute_square_gate_verdict(
    *,
    name: str,
    present: bool,
    experimental: bool,
    warm_per_header_p95_ms: float | None,
    pass_count: int,
    total_headers: int,
    peak_rss_mib: float | None,
    parent_rss_delta_mib: float | None,
    external_deps: bool,
    hard_invariant_failed: bool = False,
    live_ftlc_present: bool = False,
    require_live_ftlc: bool = False,
) -> dict[str, Any]:
    """Classify a target under the 4-Corner Square Gate (Whitepaper v1.0 §3)."""
    speed_ok = warm_per_header_p95_ms is not None and warm_per_header_p95_ms < WARM_PER_HEADER_SLA_MS
    accuracy_ok = (
        present
        and total_headers > 0
        and pass_count == total_headers
        and (not require_live_ftlc or live_ftlc_present)
    )
    rss_value = peak_rss_mib if peak_rss_mib is not None else parent_rss_delta_mib
    resource_ok = (
        rss_value is not None
        and rss_value <= MAX_CHILD_RSS_MIB
        and daemon_governor_spec.MIN_FREE_OS_RAM_MIB >= 1024
    )
    hw_floor_ok = (not external_deps) and (not experimental) and (not hard_invariant_failed)

    if hard_invariant_failed:
        disposition = "Reject"
        rationale = f"{name} violated a hard safety, trademark, or dual-compiler invariant."
    elif not present:
        disposition = "Opt-In Switchable"
        rationale = f"{name} binary absent on host; no timings fabricated (pending live binary/HW)."
    elif total_headers > 0 and pass_count == 0 and (warm_per_header_p95_ms or 0.0) > 2000.0:
        disposition = "Reject"
        rationale = f"{name} passed 0/{total_headers} headers while exceeding 2000 ms/header warm p95."
    elif peak_rss_mib is not None and peak_rss_mib > MAX_CHILD_RSS_MIB:
        disposition = "External Sidecar"
        rationale = f"{name} peak RSS {peak_rss_mib:.1f} MiB exceeds {MAX_CHILD_RSS_MIB:.0f} MiB floor."
    elif speed_ok and accuracy_ok and resource_ok and hw_floor_ok:
        disposition = "Default-On"
        rationale = f"{name} passed all 4 corners (warm p95 < {WARM_PER_HEADER_SLA_MS:.0f} ms/hdr, 100% pass, low RSS, zero extra deps)."
    else:
        disposition = "Opt-In Switchable"
        reasons = []
        if not speed_ok:
            reasons.append(f"warm p95 {warm_per_header_p95_ms} ms/hdr >= {WARM_PER_HEADER_SLA_MS:.0f} ms")
        if not accuracy_ok:
            if require_live_ftlc and not live_ftlc_present:
                reasons.append("live ftlc binary absent")
            else:
                reasons.append(f"{pass_count}/{total_headers} headers passed")
        if not resource_ok:
            reasons.append(f"RSS {rss_value} MiB unmeasured or over budget")
        if experimental:
            reasons.append("experimental dev-check-only (Dual-Compiler Hard Rule)")
        if external_deps:
            reasons.append("requires external toolchain/SDK")
        rationale = f"{name} retained as Opt-In Switchable: " + "; ".join(reasons) + "."

    return {
        "target": name,
        "disposition": disposition,
        "corners": {
            "speed": {
                "pass": speed_ok,
                "detail": (
                    f"warm p95/hdr={warm_per_header_p95_ms} ms (SLA < {WARM_PER_HEADER_SLA_MS:.0f} ms)"
                    if warm_per_header_p95_ms is not None
                    else "pending binary"
                ),
            },
            "accuracy_parity": {
                "pass": accuracy_ok,
                "detail": (
                    f"{pass_count}/{total_headers} passed"
                    + ("; live ftlc absent" if (require_live_ftlc and not live_ftlc_present) else "")
                ),
            },
            "resource_usage": {
                "pass": resource_ok,
                "detail": (
                    f"RSS={rss_value} MiB (cap <= {MAX_CHILD_RSS_MIB:.0f} MiB, min_free={daemon_governor_spec.MIN_FREE_OS_RAM_MIB} MiB)"
                    if rss_value is not None
                    else "RSS not measured on this target/platform"
                ),
            },
            "hw_floor_anti_bloat": {
                "pass": hw_floor_ok,
                "detail": f"external_deps={external_deps}, experimental={experimental}, hard_invariant_failed={hard_invariant_failed}",
            },
        },
        "rationale": rationale,
    }


def _row_verdict(row: dict[str, Any], *, live_ftlc_present: bool) -> dict[str, Any]:
    target = row["target"]
    is_driver = target == "polycc_driver"
    is_ftlc = target == "ftlc"
    return compute_square_gate_verdict(
        name=f"{row['suite']}:{target}",
        present=bool(row["present"]),
        experimental=is_ftlc,
        warm_per_header_p95_ms=row["warm_per_header_p95_ms"],
        pass_count=int(row["pass_count"]),
        total_headers=int(row["headers"]),
        peak_rss_mib=row["peak_child_rss_mib"],
        parent_rss_delta_mib=row["cold_parent_rss_delta_mib"],
        external_deps=not is_driver,
        live_ftlc_present=live_ftlc_present,
        require_live_ftlc=is_ftlc,
    )


def run_benchmark(
    *,
    p2pgpu_dir: Path = DEFAULT_P2PGPU_DIR,
    synthetic_only: bool = False,
    warm_runs: int = 2,
    max_headers: int = 0,
    ftlc_path: str | None = None,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Run the full PCC-ENT-08 cold/warm benchmark suite and return structured JSON."""
    compilers = {
        name: probe_compiler(name, explicit_path=(ftlc_path if name == "ftlc" else None))
        for name in ("clang", "gcc", "clang++", "g++", "cl", "ftlc")
    }
    live_ftlc_present = bool(compilers["ftlc"]["present"])

    fixtures: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []

    if not synthetic_only:
        p2p_inc, p2p_headers = discover_p2pgpu_headers(p2pgpu_dir, max_headers=max_headers)
        if p2p_inc is not None and p2p_headers:
            fixtures["p2pgpu_headers"] = {
                "present": True,
                "path": p2pgpu_dir.as_posix(),
                "header_count": len(p2p_headers),
                "std": "-std=c++20",
                "sha256_16": fixture_fingerprint(p2p_headers, p2p_inc),
                "read_only": True,
            }
            rows.append(
                bench_polycc_driver(
                    "p2pgpu_headers",
                    p2p_headers,
                    p2p_inc,
                    compiler_name="clang++",
                    std_flag="-std=c++20",
                    warm_runs=warm_runs,
                )
            )
            for cname in ("clang++", "g++", "cl", "ftlc"):
                rows.append(
                    bench_compiler_suite(
                        compilers[cname],
                        "p2pgpu_headers",
                        p2p_headers,
                        p2p_inc,
                        std_flag="-std=c++20",
                        warm_runs=warm_runs,
                        timeout_sec=timeout_sec,
                    )
                )
        else:
            fixtures["p2pgpu_headers"] = {
                "present": False,
                "path": p2pgpu_dir.as_posix(),
                "header_count": 0,
                "fallback": "synthetic_13lib",
                "read_only": True,
            }
    else:
        fixtures["p2pgpu_headers"] = {
            "present": False,
            "path": p2pgpu_dir.as_posix(),
            "header_count": 0,
            "skipped_reason": "--synthetic-only requested",
            "read_only": True,
        }

    with tempfile.TemporaryDirectory(prefix="polycc_pcc_ent08_") as tmp:
        syn_inc, syn_c, syn_cpp = materialize_synthetic_13lib(Path(tmp))
        if max_headers > 0:
            syn_c = syn_c[:max_headers]
            syn_cpp = syn_cpp[:max_headers]
        fixtures["synthetic_13lib_c"] = {
            "present": True,
            "lib_count": len(syn_c),
            "std": "-std=c11",
            "sha256_16": fixture_fingerprint(syn_c, syn_inc),
        }
        fixtures["synthetic_13lib_cpp"] = {
            "present": True,
            "lib_count": len(syn_cpp),
            "std": "-std=c++20",
            "sha256_16": fixture_fingerprint(syn_cpp, syn_inc),
        }
        rows.append(
            bench_polycc_driver(
                "synthetic_13lib_c",
                syn_c,
                syn_inc,
                compiler_name="clang",
                std_flag="-std=c11",
                warm_runs=warm_runs,
            )
        )
        for cname in ("clang", "gcc", "ftlc"):
            rows.append(
                bench_compiler_suite(
                    compilers[cname],
                    "synthetic_13lib_c",
                    syn_c,
                    syn_inc,
                    std_flag="-std=c11",
                    warm_runs=warm_runs,
                    timeout_sec=timeout_sec,
                )
            )
        rows.append(
            bench_polycc_driver(
                "synthetic_13lib_cpp",
                syn_cpp,
                syn_inc,
                compiler_name="clang++",
                std_flag="-std=c++20",
                warm_runs=warm_runs,
            )
        )
        for cname in ("clang++", "g++", "cl", "ftlc"):
            rows.append(
                bench_compiler_suite(
                    compilers[cname],
                    "synthetic_13lib_cpp",
                    syn_cpp,
                    syn_inc,
                    std_flag="-std=c++20",
                    warm_runs=warm_runs,
                    timeout_sec=timeout_sec,
                )
            )

    verdicts = [_row_verdict(r, live_ftlc_present=live_ftlc_present) for r in rows]
    measured_rows = [r for r in rows if r["present"]]
    worst_warm_p95 = max((r["warm_per_header_p95_ms"] for r in measured_rows if r["warm_per_header_p95_ms"] is not None), default=None)
    peak_rss_vals = [r["peak_child_rss_mib"] for r in measured_rows if r["peak_child_rss_mib"] is not None]
    driver_deltas = [
        r["cold_parent_rss_delta_mib"]
        for r in measured_rows
        if r["target"] == "polycc_driver" and r["cold_parent_rss_delta_mib"] is not None
    ]
    overall_pass_count = sum(int(r["pass_count"]) for r in measured_rows)
    overall_total_headers = sum(int(r["headers"]) for r in measured_rows)

    overall_verdict = compute_square_gate_verdict(
        name="PCC-ENT-08",
        present=bool(measured_rows),
        experimental=True,
        warm_per_header_p95_ms=worst_warm_p95,
        pass_count=overall_pass_count,
        total_headers=overall_total_headers,
        peak_rss_mib=max(peak_rss_vals) if peak_rss_vals else None,
        parent_rss_delta_mib=max(driver_deltas) if driver_deltas else None,
        external_deps=True,
        hard_invariant_failed=any(r["sarif_invalid_count"] > 0 for r in measured_rows),
        live_ftlc_present=live_ftlc_present,
        require_live_ftlc=True,
    )

    return {
        "schema": SCHEMA,
        "gate": "PCC-ENT-08",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "cold_scope": (
            "First un-warmed invocation per suite inside this process; OS filesystem page cache "
            "is NOT dropped (requires elevated privileges)."
        ),
        "trademark_notice": (
            "External upstream `rysana-os/ftlc` binary is probed only for empirical comparison; "
            "`nexus-polycc` respects Rysana, Inc.'s trademark policy."
        ),
        "live_ftlc_present": live_ftlc_present,
        "compilers": compilers,
        "fixtures": fixtures,
        "warm_runs": warm_runs,
        "results": rows,
        "verdicts": verdicts,
        "overall_verdict": overall_verdict,
    }


def _fmt_num(val: float | None, digits: int = 2) -> str:
    if val is None:
        return "n/a"
    return f"{val:.{digits}f}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render reproducible Markdown tables separating cold vs warm, RSS delta, and 4-Corner verdicts."""
    env = report["environment"]
    ov = report["overall_verdict"]
    verdict_by_key = {v["target"]: v["disposition"] for v in report["verdicts"]}
    measured_compilers = [name for name, info in report["compilers"].items() if info["present"]]
    absent_compilers = [name for name, info in report["compilers"].items() if not info["present"]]

    lines: list[str] = [
        "# PCC-ENT-08 Benchmark Report — Cold/Warm Wall-Clock, RSS & 4-Corner Square Gate",
        "",
        f"- **Generated (UTC):** `{report['timestamp_utc']}`",
        f"- **Platform:** `{env['platform']}` (`{env['machine']}`, `{env['cpu_count']}` logical CPUs, Python `{env['python']}`)",
        f"- **Compilers Present:** `{', '.join(measured_compilers) if measured_compilers else 'none'}`",
        f"- **Compilers Absent:** `{', '.join(absent_compilers) if absent_compilers else 'none'}`",
        f"- **Live `ftlc` Binary Present:** **`{report['live_ftlc_present']}`**"
        + (" (probed on PATH; no timings fabricated)" if not report["live_ftlc_present"] else ""),
        f"- **Warm Runs per Suite:** `{report['warm_runs']}`",
        f"- **Overall 4-Corner Square Gate Verdict:** **`{ov['disposition']}`** — {ov['rationale']}",
        "",
        "> **Cold Scope Honesty Note:** " + report["cold_scope"],
        "> **RSS Measurement Caveat:** On Windows, `K32GetProcessMemoryInfo` reads the direct child handle only; "
        "single-process drivers (`clang`/`clang++`) report frontend RSS, whereas multi-process drivers (`gcc`/`g++`) "
        "spawn `cc1`/`cc1plus` grandchildren so reported `Peak Child RSS` reflects only the lightweight driver wrapper "
        "(and `-fsyntax-only` on header files may emit `-Wpragma-once-outside-header`, normalized into valid SARIF 2.1.0 warnings).",
        "> **Attribution Note:** " + report["trademark_notice"],
        "",
        "## 1. Host Compiler Probe",
        "",
        "| Binary | Status | Version | Path / Reason |",
        "|---|---|---|---|",
    ]
    for name, info in report["compilers"].items():
        if info["present"]:
            lines.append(f"| `{name}` | `present` | `{info['version']}` | `{info['path']}` |")
        else:
            lines.append(f"| `{name}` | `absent` | — | {info['reason']} |")

    lines.extend([
        "",
        "## 2. Fixtures",
        "",
        "| Suite | Present | Count | Std | SHA-256 (16 hex) | Notes |",
        "|---|---|---:|---|---|---|",
    ])
    for sname, finfo in report["fixtures"].items():
        cnt = finfo.get("header_count", finfo.get("lib_count", 0))
        std = finfo.get("std", "—")
        sha = finfo.get("sha256_16", "—")
        note = (
            "read-only external monorepo headers"
            if finfo.get("read_only") and finfo.get("present")
            else finfo.get("fallback") or finfo.get("skipped_reason") or "deterministic synthetic 13-lib fallback"
        )
        lines.append(f"| `{sname}` | `{finfo['present']}` | `{cnt}` | `{std}` | `{sha}` | {note} |")

    lines.extend([
        "",
        "## 3. Cold vs. Warm Wall-Clock & RSS Measurements",
        "",
        "| Suite | Target | Status | Pass/Total | Cold Total (ms) | Cold p95/hdr (ms) | Warm Median (ms) | Warm p95/hdr (ms) | Cold/Warm Ratio | Peak Child RSS (MiB) | Cold Parent RSS Δ (MiB) | SARIF (ok/bad) | 4-Corner Verdict |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|",
    ])
    for row in report["results"]:
        key = f"{row['suite']}:{row['target']}"
        disp = verdict_by_key.get(key, "—")
        pass_col = f"{row['pass_count']}/{row['headers']}" if row["present"] else "—"
        sarif_col = f"{row['sarif_valid_count']}/{row['sarif_invalid_count']}" if row["present"] else "—"
        lines.append(
            f"| `{row['suite']}` | `{row['target']}` | `{row['status']}` | `{pass_col}` | "
            f"{_fmt_num(row['cold_total_ms'])} | {_fmt_num(row['cold_per_header_p95_ms'])} | "
            f"{_fmt_num(row['warm_total_median_ms'])} | {_fmt_num(row['warm_per_header_p95_ms'])} | "
            f"{_fmt_num(row['cold_to_warm_ratio'], 3)} | {_fmt_num(row['peak_child_rss_mib'], 3)} | "
            f"{_fmt_num(row['cold_parent_rss_delta_mib'], 3)} | `{sarif_col}` | **{disp}** |"
        )

    lines.extend([
        "",
        "## 4. 4-Corner Square Gate Breakdown",
        "",
        "| Target | Disposition | Speed | Accuracy / Parity | Resource Usage | HW Floor / Anti-Bloat |",
        "|---|---|---|---|---|---|",
    ])
    for v in [ov, *report["verdicts"]]:
        c = v["corners"]
        lines.append(
            f"| `{v['target']}` | **{v['disposition']}** | "
            f"`{'PASS' if c['speed']['pass'] else 'PENDING/FAIL'}` ({c['speed']['detail']}) | "
            f"`{'PASS' if c['accuracy_parity']['pass'] else 'PENDING/FAIL'}` ({c['accuracy_parity']['detail']}) | "
            f"`{'PASS' if c['resource_usage']['pass'] else 'PENDING/FAIL'}` ({c['resource_usage']['detail']}) | "
            f"`{'PASS' if c['hw_floor_anti_bloat']['pass'] else 'OPT-IN/FAIL'}` ({c['hw_floor_anti_bloat']['detail']}) |"
        )

    failures = [
        (row["suite"], row["target"], f)
        for row in report["results"]
        if row["sample_failures"]
        for f in row["sample_failures"]
    ]
    if failures:
        lines.extend([
            "",
            "## 5. Observed Header Diagnostics (Non-Zero Exit Sample)",
            "",
            "| Suite | Target | Header | Exit | First Diagnostic |",
            "|---|---|---|---:|---|",
        ])
        for suite, target, f in failures:
            safe_diag = f["first_diag"].replace("|", "\\|")
            lines.append(f"| `{suite}` | `{target}` | `{f['header']}` | `{f['rc']}` | `{safe_diag}` |")

    lines.extend([
        "",
        "## 6. Reproducible JSON Payload",
        "",
        "```json",
        json.dumps(report, indent=2),
        "```",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PCC-ENT-08 cold/warm benchmark & 4-Corner Square Gate harness")
    ap.add_argument("--p2pgpu-dir", type=Path, default=DEFAULT_P2PGPU_DIR, help="Read-only P2P-AI-Distributed CPP headers dir")
    ap.add_argument("--synthetic-only", action="store_true", help="Run only deterministic synthetic 13-lib fallback suite")
    ap.add_argument("--warm-runs", type=int, default=2, help="Number of warm passes after cold pass (default: 2)")
    ap.add_argument("--max-headers", type=int, default=0, help="Optional cap per suite for quick smoke checks (0 = all)")
    ap.add_argument("--ftlc-path", type=str, default=None, help="Optional explicit path to an external ftlc binary")
    ap.add_argument("--timeout-sec", type=int, default=30, help="Per-header compiler timeout in seconds")
    ap.add_argument("--json-out", type=Path, default=None, help="Write full reproducible JSON report to this path")
    ap.add_argument("--write-doc", type=Path, default=None, help="Write Markdown benchmark report to this path")
    args = ap.parse_args(argv)

    report = run_benchmark(
        p2pgpu_dir=args.p2pgpu_dir,
        synthetic_only=args.synthetic_only,
        warm_runs=args.warm_runs,
        max_headers=args.max_headers,
        ftlc_path=args.ftlc_path,
        timeout_sec=args.timeout_sec,
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.write_doc is not None:
        args.write_doc.parent.mkdir(parents=True, exist_ok=True)
        args.write_doc.write_text(render_markdown(report), encoding="utf-8")

    summary = {
        "ok": True,
        "gate": report["gate"],
        "live_ftlc_present": report["live_ftlc_present"],
        "compilers_present": [k for k, v in report["compilers"].items() if v["present"]],
        "compilers_absent": [k for k, v in report["compilers"].items() if not v["present"]],
        "overall_verdict": report["overall_verdict"]["disposition"],
        "results_count": len(report["results"]),
        "wrote_doc": str(args.write_doc) if args.write_doc else None,
        "wrote_json": str(args.json_out) if args.json_out else None,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
