#!/usr/bin/env python3
"""nexus-polycc Phase 1 zero-dependency driver: profile validation, compile_commands.json ingest, SARIF 2.1.0 normalizer.

Safety invariants:
  - Never executes shell commands (zero shell=True); builds structured argv lists only.
  - Rejects path traversal segments ('..') and shell injection metacharacters in compile_commands entries.
  - Enforces Dual-Compiler Hard Rule: every experimental profile must have default_enabled: false
    and a valid non-experimental production_fallback_id.
  - Never emits 'FTLC' as nexus-polycc's brand name (respects Rysana, Inc. trademark policy).
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

DEFAULT_PROFILES = Path(__file__).resolve().parents[2] / "profiles" / "compiler-profiles-v1.json"
ALL_PROFILE_FILES = (
    DEFAULT_PROFILES,
    Path(__file__).resolve().parents[2] / "profiles" / "os-gpu-profiles-v1.json",
    Path(__file__).resolve().parents[2] / "profiles" / "legacy-hdl-profiles-v1.json",
)
MAX_ENTRIES = 10_000
MAX_ARGV = 512
MAX_TOKEN_LEN = 4096
DIAG_RE = re.compile(
    r"^(?P<file>(?:[A-Za-z]:)?[^:\r\n]+):(?P<line>\d+)(?::(?P<col>\d+))?:\s*(?P<sev>fatal error|error|warning|note|info):\s*(?P<msg>.+)$",
    re.IGNORECASE,
)
SAFE_FLAG_RE = re.compile(r"^[A-Za-z0-9_./:=+,\-\\]+\Z")
TRAVERSAL_RE = re.compile(r"(?:^|[/\\=:]|[/-][A-Za-z]+)\.\.(?:$|[/\\])")
_RELEASE_FLAGS = frozenset(("-O2", "-O3", "/O2", "-DNDEBUG"))
_EXTENDED_RELEASE_FLAGS = _RELEASE_FLAGS | frozenset(("--release", "-Ofast", "-Os", "-Oz"))
MAX_SCAN_BYTES = 1_048_576
MAX_SCAN_NESTING = 128
MAX_OPS_PER_BYTE = 8
MAX_PATTERN_LEN = 256
MAX_PATTERN_DEPTH = 16
_CUDA_ARCH_RE = re.compile(r"^sm_\d{2,3}[a-z]?\Z")
_CUDA_GENCODE_RE = re.compile(r"^arch=compute_\d{2,3},code=(?:sm|compute)_\d{2,3}[a-z]?\Z")

SYNC_060_DEV_CHECK_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "id": "cuda-dev-check",
        "family": "cuda-dev-check",
        "roles": ["dev-check"],
        "experimental": True,
        "default_enabled": False,
        "dev_check_only": True,
        "production_fallback_id": "clang-production",
        "production_compiler_required": "nvcc",
        "release_eligible": False,
        "binary_names": ["nexus-polycc", "clang"],
        "flag_map": {
            "std_c": "-std=c++20",
            "warn_all": "-Wall -Wextra",
            "freestanding": "",
            "syntax_only": "-fsyntax-only",
            "nvcc_arch": "--cuda-gpu-arch=",
            "nvcc_relaxed_constexpr": "--cuda-relaxed-constexpr-check",
        },
        "object_formats": ["none-check-only"],
        "debug_formats": ["sarif-2.1.0", "json"],
        "needs": ["fs.read"],
        "fails": ["syntax_error", "kernel_error", "release_build_refused"],
        "provide": ["check.gpu.cuda.fast", "map.nvcc.flags"],
    },
    {
        "id": "openmp-c-cpp",
        "family": "openmp",
        "roles": ["dev-check"],
        "experimental": True,
        "default_enabled": False,
        "dev_check_only": True,
        "production_fallback_id": "clang-production",
        "production_compiler_required": "clang",
        "release_eligible": False,
        "binary_names": ["nexus-polycc", "clang", "gcc"],
        "flag_map": {
            "std_c": "-std=c23",
            "warn_all": "-Wall -Wextra -fopenmp",
            "freestanding": "",
            "syntax_only": "-fsyntax-only",
            "openmp": "-fopenmp",
        },
        "object_formats": ["none-check-only"],
        "debug_formats": ["sarif-2.1.0", "json"],
        "needs": ["fs.read"],
        "fails": ["syntax_error", "omp_clause_error", "release_build_refused"],
        "provide": ["check.c.openmp", "check.cpp.openmp"],
    },
)
SYNC_060_BY_ID: dict[str, dict[str, Any]] = {p["id"]: p for p in SYNC_060_DEV_CHECK_PROFILES}
SYNC_062_DEV_CHECK_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "id": "ts-x64-windows-dev-check",
        "family": "ts-dev-check",
        "roles": ["dev-check"],
        "experimental": True,
        "default_enabled": False,
        "dev_check_only": True,
        "production_fallback_id": "node-ts-check",
        "production_compiler_required": "tsc",
        "release_eligible": False,
        "requires_sha256_verify": True,
        "portable_avx2_required": False,
        "binary_names": ["nexus-polycc", "tsc"],
        "flag_map": {
            "no_emit": "--noEmit",
            "strict": "--strict",
            "pretty": "--pretty false",
        },
        "object_formats": ["none-check-only"],
        "debug_formats": ["sarif-2.1.0", "json"],
        "needs": ["fs.read", "hash.sha256"],
        "fails": ["type_error", "checksum_mismatch", "release_build_refused"],
        "provide": ["check.ts.windows.x64.fast"],
    },
)
SYNC_062_BY_ID: dict[str, dict[str, Any]] = {p["id"]: p for p in SYNC_062_DEV_CHECK_PROFILES}
SEVERITY_MAP = {
    "fatal error": "error",
    "error": "error",
    "warning": "warning",
    "note": "note",
    "info": "note",
}


def load_profiles(path: Path = DEFAULT_PROFILES) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    validate_profiles(doc)
    return doc


def load_all_profiles(paths: tuple[Path, ...] = ALL_PROFILE_FILES) -> dict[str, Any]:
    combined: list[dict[str, Any]] = []
    for path in paths:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("schema") != "nexus.polycc.profiles.v1":
            raise ValueError(f"{path.name}: schema must be 'nexus.polycc.profiles.v1'")
        if doc.get("project") != "nexus-polycc":
            raise ValueError(f"{path.name}: project must be 'nexus-polycc' (never trademarked upstream name)")
        entries = doc.get("profiles")
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{path.name}: profiles must be a non-empty list")
        combined.extend(entries)
    merged = {
        "schema": "nexus.polycc.profiles.v1",
        "project": "nexus-polycc",
        "profiles": combined,
    }
    validate_profiles(merged)
    return merged


def validate_profiles(doc: dict[str, Any]) -> None:
    if doc.get("schema") != "nexus.polycc.profiles.v1":
        raise ValueError("schema must be 'nexus.polycc.profiles.v1'")
    if doc.get("project") != "nexus-polycc":
        raise ValueError("project must be 'nexus-polycc' (never trademarked upstream name)")
    profiles = doc.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("profiles must be a non-empty list")
    by_id: dict[str, dict[str, Any]] = {}
    for p in profiles:
        pid = p.get("id")
        if not isinstance(pid, str) or not pid or pid in by_id:
            raise ValueError(f"invalid or duplicate profile id: {pid!r}")
        for key in ("needs", "fails", "provide"):
            if not isinstance(p.get(key), list):
                raise ValueError(f"profile {pid}: missing capability contract list {key!r}")
        if p.get("experimental"):
            if p.get("default_enabled") is not False:
                raise ValueError(f"profile {pid}: experimental profiles MUST set default_enabled: false")
            if "production" in p.get("roles", []):
                raise ValueError(f"profile {pid}: experimental profiles MUST NOT claim 'production' role")
        by_id[pid] = p
    for pid, p in by_id.items():
        if p.get("experimental"):
            fb = p.get("production_fallback_id")
            if not isinstance(fb, str) or fb not in by_id:
                raise ValueError(f"profile {pid}: missing valid production_fallback_id ({fb!r})")
            if by_id[fb].get("experimental"):
                raise ValueError(f"profile {pid}: production_fallback_id {fb!r} cannot itself be experimental")


def detect_host_compilers(profiles_doc: dict[str, Any]) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for p in profiles_doc["profiles"]:
        resolved = None
        for b in p["binary_names"]:
            path = shutil.which(b)
            if path:
                resolved = path
                break
        found[p["id"]] = resolved
    return found


FAMILY_TO_PROFILE: dict[str, str] = {
    "c": "clang-production",
    "embedded_c": "sdcc-embedded",
    "cpp": "clang-production",
    "ue5_cpp": "clang-production",
    "rust": "rustc-production",
    "go": "go-production",
    "dotnet": "dotnet-production",
    "jvm": "javac-production",
    "js_ts": "node-ts-check",
    "python": "python-production",
    "zig": "zig-dev",
    "hdl": "asic-verilator-sv",
    "vhdl": "ghdl-vhdl",
    "fortran": "gfortran-hpc",
    "cobol": "gnucobol-legacy",
    "ada": "gnat-ada-spark",
    "pascal": "fpc-pascal",
    "asm": "nasm-x86_64",
    "wasm": "wasm-emscripten",
    "gpu_shader": "webgpu-wgsl",
    "gdscript": "godot-gdscript",
    "os_kernel": "os-kernel-freestanding",
    "compcert": "formal-compcert-c",
    "polyglot_c_abi": "clang-production",
}


def resolve_profile_for_family(
    family: str,
    mode: str = "dev-check",
    profiles_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve a compiler family to its Dual-Compiler profile & non-experimental production fallback."""
    if mode not in ("dev-check", "production"):
        raise ValueError(f"invalid mode: {mode!r}")
    doc = profiles_doc if profiles_doc is not None else load_all_profiles()
    by_id = {p["id"]: p for p in doc["profiles"]}
    pid = FAMILY_TO_PROFILE.get(family, "clang-production")
    if pid not in by_id:
        pid = "clang-production"
    selected = by_id[pid]
    is_exp = bool(selected.get("experimental"))
    fallback_id = selected.get("production_fallback_id") if is_exp else selected["id"]
    if not fallback_id or fallback_id not in by_id:
        fallback_id = "clang-production"
    effective_id = fallback_id if (mode == "production" and is_exp) else selected["id"]
    return {
        "family": family,
        "requested_profile_id": selected["id"],
        "selected_profile_id": effective_id,
        "experimental": is_exp,
        "dev_check_only": effective_id == selected["id"] and is_exp,
        "production_fallback_id": fallback_id,
        "fallback_used": effective_id != selected["id"],
        "needs": by_id[effective_id]["needs"],
        "fails": by_id[effective_id]["fails"],
        "provide": by_id[effective_id]["provide"],
    }


def load_all_profiles_with_060(paths: tuple[Path, ...] = ALL_PROFILE_FILES) -> dict[str, Any]:
    """Load the 34 base JSON profiles plus the 2 clean-room 0.6.0 dev-check-only profiles."""
    base = load_all_profiles(paths)
    merged = {
        "schema": "nexus.polycc.profiles.v1",
        "project": "nexus-polycc",
        "profiles": list(base["profiles"]) + [json.loads(json.dumps(p)) for p in SYNC_060_DEV_CHECK_PROFILES],
    }
    validate_profiles(merged)
    return merged


def get_sync_060_profile(profile_id: str) -> dict[str, Any]:
    if profile_id not in SYNC_060_BY_ID:
        raise ValueError(f"unknown 0.6.0 dev-check profile: {profile_id!r}")
    return json.loads(json.dumps(SYNC_060_BY_ID[profile_id]))


def load_all_profiles_with_062(paths: tuple[Path, ...] = ALL_PROFILE_FILES) -> dict[str, Any]:
    """Load the 34 base JSON profiles plus the 0.6.0 and 0.6.2 dev-check-only profiles (37 total)."""
    base = load_all_profiles_with_060(paths)
    merged = {
        "schema": "nexus.polycc.profiles.v1",
        "project": "nexus-polycc",
        "profiles": list(base["profiles"]) + [json.loads(json.dumps(p)) for p in SYNC_062_DEV_CHECK_PROFILES],
    }
    validate_profiles(merged)
    return merged


def get_sync_062_profile(profile_id: str) -> dict[str, Any]:
    if profile_id not in SYNC_062_BY_ID:
        raise ValueError(f"unknown 0.6.2 dev-check profile: {profile_id!r}")
    return json.loads(json.dumps(SYNC_062_BY_ID[profile_id]))


def resolve_dev_check_profile(
    profile_id: str,
    *,
    mode: str = "dev-check",
    argv: list[str] | None = None,
    profiles_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve a 0.6.0/0.6.2 dev-check-only profile and fail closed on any release/production request."""
    doc = profiles_doc if profiles_doc is not None else load_all_profiles_with_062()
    by_id = {p["id"]: p for p in doc["profiles"]}
    if profile_id not in by_id:
        raise ValueError(f"unknown profile id: {profile_id!r}")
    prof = by_id[profile_id]
    if not prof.get("dev_check_only") or not prof.get("experimental"):
        raise ValueError(f"profile {profile_id!r} is not a dev_check_only experimental profile")
    if prof.get("default_enabled") is not False:
        raise ValueError(f"profile {profile_id!r} MUST set default_enabled: false")
    if mode != "dev-check":
        raise ValueError(
            f"profile {profile_id!r} is dev_check_only and ineligible for mode={mode!r}; "
            f"use production fallback {prof.get('production_fallback_id')!r} / {prof.get('production_compiler_required', 'clang')!r}"
        )
    if argv:
        for tok in argv:
            if not isinstance(tok, str) or not _is_safe_token(tok):
                raise ValueError(f"profile {profile_id!r} rejected unsafe token: {tok!r}")
            if tok in _EXTENDED_RELEASE_FLAGS:
                raise ValueError(
                    f"profile {profile_id!r} is dev_check_only and refuses release flag {tok!r}; "
                    f"use {prof.get('production_compiler_required', 'clang')!r} for release builds"
                )
    return {
        "profile_id": prof["id"],
        "dev_check_only": True,
        "experimental": True,
        "default_enabled": False,
        "release_eligible": False,
        "production_fallback_id": prof["production_fallback_id"],
        "production_compiler_required": prof.get("production_compiler_required", prof["production_fallback_id"]),
        "needs": list(prof["needs"]),
        "fails": list(prof["fails"]),
        "provide": list(prof["provide"]),
    }


def map_cuda_dev_check_flags(argv: list[str]) -> dict[str, Any]:
    """Translate nvcc-style flags into dev-check-only syntax-check arguments (never release builds)."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    if len(argv) > MAX_ARGV:
        raise ValueError(f"argv exceeds MAX_ARGV ({MAX_ARGV})")
    meta = resolve_dev_check_profile("cuda-dev-check", mode="dev-check", argv=argv)
    mapped: list[str] = ["-fsyntax-only", "-x", "cuda"]
    warnings: list[str] = []
    i = 0
    # Allow optional leading compiler binary name (e.g., nvcc)
    first_name = Path(argv[0]).name.lower()
    if first_name in ("nvcc", "nvcc.exe", "clang", "clang++", "nexus-polycc"):
        i = 1
    while i < len(argv):
        tok = argv[i]
        if tok in ("-o", "--output-file"):
            if i + 1 >= len(argv):
                raise ValueError(f"missing argument after {tok!r}")
            i += 2  # Strip artifact output path in check-only mode
            continue
        if tok == "-c" or tok == "--compile":
            i += 1
            continue
        if tok.startswith("-arch="):
            arch = tok[len("-arch="):]
            if not _CUDA_ARCH_RE.fullmatch(arch):
                raise ValueError(f"invalid CUDA arch token: {arch!r}")
            mapped.append(f"--cuda-gpu-arch={arch}")
        elif tok == "-arch":
            if i + 1 >= len(argv) or not _CUDA_ARCH_RE.fullmatch(argv[i + 1]):
                raise ValueError("invalid or missing argument after -arch")
            mapped.append(f"--cuda-gpu-arch={argv[i + 1]}")
            i += 1
        elif tok == "-gencode":
            if i + 1 >= len(argv) or not _CUDA_GENCODE_RE.fullmatch(argv[i + 1]):
                raise ValueError("invalid or missing argument after -gencode")
            spec = argv[i + 1]
            code_part = spec.split("code=", 1)[1]
            mapped.append(f"--cuda-gpu-arch={code_part.replace('compute_', 'sm_')}")
            i += 1
        elif tok == "-Xcompiler":
            if i + 1 >= len(argv):
                raise ValueError("missing argument after -Xcompiler")
            host_flag = argv[i + 1]
            if host_flag in _EXTENDED_RELEASE_FLAGS:
                raise ValueError(f"cuda-dev-check refuses release host flag {host_flag!r}")
            mapped.append(host_flag)
            i += 1
        elif tok.startswith("-Xcompiler="):
            host_flag = tok[len("-Xcompiler="):]
            if host_flag in _EXTENDED_RELEASE_FLAGS:
                raise ValueError(f"cuda-dev-check refuses release host flag {host_flag!r}")
            mapped.append(host_flag)
        elif tok == "--expt-relaxed-constexpr":
            mapped.append("--cuda-relaxed-constexpr-check")
        elif tok == "-rdc=true":
            mapped.append("--rdc-check-only")
        elif tok == "--use_fast_math":
            warnings.append("--use_fast_math ignored in dev-check accuracy mode")
        elif tok.startswith(("-I", "-D", "-std=", "-W")) or tok.endswith((".cu", ".cuh", ".cpp", ".cc", ".h", ".hpp")):
            mapped.append(tok)
        else:
            raise ValueError(f"unsupported cuda-dev-check flag: {tok!r}")
        i += 1
    return {
        **meta,
        "mapped_argv": mapped,
        "warnings": warnings,
    }


def map_ts_windows_dev_check_flags(argv: list[str]) -> dict[str, Any]:
    """Build dev-check-only Windows x64 TypeScript check flags (`--noEmit`, never release builds)."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    if len(argv) > MAX_ARGV:
        raise ValueError(f"argv exceeds MAX_ARGV ({MAX_ARGV})")
    meta = resolve_dev_check_profile("ts-x64-windows-dev-check", mode="dev-check", argv=argv)
    mapped: list[str] = ["--noEmit"]
    i = 0
    first_name = Path(argv[0]).name.lower()
    if first_name in ("tsc", "tsc.cmd", "tsc.exe", "nexus-polycc", "ftl-ts", "ftl-ts.exe"):
        i = 1
    refused_emit = frozenset(("--outDir", "--outFile", "--emitDeclarationOnly", "--build", "-b", "-o"))
    while i < len(argv):
        tok = argv[i]
        if tok in refused_emit or tok.startswith(("--outDir=", "--outFile=")):
            raise ValueError(f"ts-x64-windows-dev-check refuses emit flag {tok!r}")
        if tok == "--noEmit":
            i += 1
            continue
        if tok in ("-p", "--project"):
            if i + 1 >= len(argv):
                raise ValueError(f"missing argument after {tok!r}")
            mapped.extend([tok, argv[i + 1]])
            i += 2
            continue
        if tok in ("--strict", "--skipLibCheck", "--noUnusedLocals", "--noUnusedParameters"):
            mapped.append(tok)
        elif tok == "--pretty":
            if i + 1 >= len(argv) or argv[i + 1] not in ("true", "false"):
                raise ValueError("invalid or missing argument after --pretty")
            mapped.extend([tok, argv[i + 1]])
            i += 1
        elif tok.endswith((".ts", ".tsx", ".mts", ".cts", ".d.ts", ".json")):
            mapped.append(tok)
        else:
            raise ValueError(f"unsupported ts-x64-windows-dev-check flag: {tok!r}")
        i += 1
    return {
        **meta,
        "requires_sha256_verify": True,
        "portable_avx2_required": False,
        "mapped_argv": mapped,
    }


def map_openmp_dev_check_flags(argv: list[str]) -> dict[str, Any]:
    """Build dev-check-only OpenMP C/C++ syntax-check arguments (-fopenmp, never release builds)."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list")
    if len(argv) > MAX_ARGV:
        raise ValueError(f"argv exceeds MAX_ARGV ({MAX_ARGV})")
    meta = resolve_dev_check_profile("openmp-c-cpp", mode="dev-check", argv=argv)
    mapped: list[str] = ["-fsyntax-only"]
    has_omp = False
    i = 0
    first_name = Path(argv[0]).name.lower()
    if first_name in ("clang", "clang++", "gcc", "g++", "nexus-polycc", "clang.exe", "gcc.exe"):
        i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "-o":
            if i + 1 >= len(argv):
                raise ValueError("missing argument after -o")
            i += 2
            continue
        if tok == "-c":
            i += 1
            continue
        if tok == "-fopenmp":
            has_omp = True
            mapped.append(tok)
        elif tok == "-fopenmp-simd" or tok.startswith("-fopenmp-targets="):
            mapped.append(tok)
        elif tok.startswith(("-I", "-D", "-std=", "-W")) or tok.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")):
            mapped.append(tok)
        else:
            raise ValueError(f"unsupported openmp-c-cpp flag: {tok!r}")
        i += 1
    if not has_omp:
        mapped.insert(1, "-fopenmp")
    return {
        **meta,
        "mapped_argv": mapped,
    }


def reject_superlinear_pattern(pattern: str) -> None:
    """Linear O(len(pattern)) guard rejecting nested-quantifier backtracking regexes."""
    if not isinstance(pattern, str) or len(pattern) > MAX_PATTERN_LEN:
        raise ValueError(f"pattern must be str <= {MAX_PATTERN_LEN} chars")
    stack: list[bool] = []  # Tracks whether current group contains an unbounded quantifier
    in_class = False
    escaped = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            if len(stack) >= MAX_PATTERN_DEPTH:
                raise ValueError(f"pattern nesting depth exceeds {MAX_PATTERN_DEPTH}")
            stack.append(False)
        elif ch == ")":
            if not stack:
                raise ValueError("unbalanced closing parenthesis in pattern")
            had_quant = stack.pop()
            nxt = pattern[i + 1] if (i + 1) < n else ""
            if had_quant and nxt in ("+", "*", "{"):
                raise ValueError(f"rejected super-linear nested quantifier pattern near index {i}")
            if stack and (had_quant or nxt in ("+", "*", "{")):
                stack[-1] = True
        elif ch in ("+", "*"):
            if stack:
                stack[-1] = True
        elif ch == "{":
            # Detect {m,} or {m,n} range quantifiers
            close = pattern.find("}", i + 1, min(n, i + 24))
            if close != -1 and "," in pattern[i + 1:close]:
                if stack:
                    stack[-1] = True
                i = close
        i += 1
    if stack:
        raise ValueError("unbalanced opening parenthesis in pattern")


def scan_function_body_linear(
    source: str,
    *,
    max_bytes: int = MAX_SCAN_BYTES,
    max_nesting: int = MAX_SCAN_NESTING,
    max_ops_per_byte: int = MAX_OPS_PER_BYTE,
) -> dict[str, Any]:
    """Single-pass O(N) state-machine function-body scanner (0.5.11 quadratic-fix parity).

    Zero backtracking regexes: each byte is visited once with strict caps on total bytes,
    delimiter nesting depth, and operation count.
    """
    if not isinstance(source, str):
        raise ValueError("source must be a string")
    byte_len = len(source.encode("utf-8"))
    if byte_len > max_bytes:
        raise ValueError(f"source size {byte_len} exceeds max_bytes={max_bytes} (CWE-400)")
    op_budget = max(64, len(source) * max_ops_per_byte)

    state = "NORMAL"
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    max_depth_seen = 0
    line = 1
    ops = 0
    body_open_offset = -1
    body_open_line = 1
    bodies: list[dict[str, int]] = []
    n = len(source)
    i = 0

    while i < n:
        ops += 1
        if ops > op_budget:
            raise ValueError(f"linear scan guard tripped: ops={ops} > budget={op_budget}")
        ch = source[i]
        nxt = source[i + 1] if (i + 1) < n else ""

        if state == "LINE_COMMENT":
            if ch == "\n":
                state = "NORMAL"
                line += 1
            i += 1
            continue
        if state == "BLOCK_COMMENT":
            if ch == "\n":
                line += 1
            elif ch == "*" and nxt == "/":
                state = "NORMAL"
                i += 2
                continue
            i += 1
            continue
        if state == "STR_DQ":
            if ch == "\n":
                line += 1
            elif ch == "\\":
                i += 2
                continue
            elif ch == '"':
                state = "NORMAL"
            i += 1
            continue
        if state == "STR_SQ":
            if ch == "\n":
                line += 1
            elif ch == "\\":
                i += 2
                continue
            elif ch == "'":
                state = "NORMAL"
            i += 1
            continue

        # NORMAL state
        if ch == "\n":
            line += 1
        elif ch == "/" and nxt == "/":
            state = "LINE_COMMENT"
            i += 2
            continue
        elif ch == "/" and nxt == "*":
            state = "BLOCK_COMMENT"
            i += 2
            continue
        elif ch == '"':
            state = "STR_DQ"
        elif ch == "'":
            state = "STR_SQ"
        elif ch == "{":
            if brace_depth == 0:
                body_open_offset = i
                body_open_line = line
            brace_depth += 1
            total_depth = brace_depth + paren_depth + bracket_depth
            if total_depth > max_depth_seen:
                max_depth_seen = total_depth
            if total_depth > max_nesting:
                raise ValueError(f"nesting depth {total_depth} exceeds max_nesting={max_nesting} at line {line}")
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                raise ValueError(f"unbalanced closing brace at line {line}")
            if brace_depth == 0 and body_open_offset >= 0:
                if len(bodies) < 4096:
                    bodies.append({
                        "open_offset": body_open_offset,
                        "close_offset": i,
                        "line_start": body_open_line,
                        "line_end": line,
                    })
                body_open_offset = -1
        elif ch == "(":
            paren_depth += 1
            total_depth = brace_depth + paren_depth + bracket_depth
            if total_depth > max_depth_seen:
                max_depth_seen = total_depth
            if total_depth > max_nesting:
                raise ValueError(f"nesting depth {total_depth} exceeds max_nesting={max_nesting} at line {line}")
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                raise ValueError(f"unbalanced closing paren at line {line}")
        elif ch == "[":
            bracket_depth += 1
            total_depth = brace_depth + paren_depth + bracket_depth
            if total_depth > max_depth_seen:
                max_depth_seen = total_depth
            if total_depth > max_nesting:
                raise ValueError(f"nesting depth {total_depth} exceeds max_nesting={max_nesting} at line {line}")
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                raise ValueError(f"unbalanced closing bracket at line {line}")
        i += 1

    if state in ("BLOCK_COMMENT", "STR_DQ", "STR_SQ"):
        raise ValueError(f"unterminated {state.lower()} at EOF")
    if brace_depth != 0 or paren_depth != 0 or bracket_depth != 0:
        raise ValueError(
            f"unbalanced delimiters at EOF (brace={brace_depth}, paren={paren_depth}, bracket={bracket_depth})"
        )
    return {
        "ok": True,
        "bytes": byte_len,
        "chars": n,
        "ops": ops,
        "ops_per_char": round(ops / n, 4) if n else 0.0,
        "max_depth_seen": max_depth_seen,
        "body_count": len(bodies),
        "bodies": bodies,
    }


def _classify_compiler(argv0: str) -> str:
    name = Path(argv0).name.lower()
    if "clang" in name:
        return "clang-production"
    if name in ("cl", "cl.exe"):
        return "msvc-production"
    if "gcc" in name or "g++" in name:
        return "gcc-production"
    return "polycc-fastcheck-c"


def _is_safe_token(tok: str) -> bool:
    if len(tok) > MAX_TOKEN_LEN or not tok:
        return False
    if "\x00" in tok or "\n" in tok or "\r" in tok:
        return False
    if ".." in tok:
        if ".." in tok.replace("\\", "/").split("/"):
            return False
        if TRAVERSAL_RE.search(tok):
            return False
    return bool(SAFE_FLAG_RE.fullmatch(tok))


def ingest_compile_commands(entries: list[dict[str, Any]], mode: str = "dev-check") -> list[dict[str, Any]]:
    if mode not in ("dev-check", "production"):
        raise ValueError(f"invalid mode: {mode!r}")
    if not isinstance(entries, list):
        raise ValueError("compile_commands must be a list")
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"compile_commands exceeds MAX_ENTRIES ({MAX_ENTRIES})")
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"compile_commands[{idx}] must be an object")
        if "arguments" in entry:
            if not isinstance(entry["arguments"], list):
                raise ValueError(f"compile_commands[{idx}] arguments must be a list")
            argv = list(entry["arguments"])
        elif "command" in entry and isinstance(entry["command"], str):
            argv = shlex.split(entry["command"], posix=False)
        else:
            raise ValueError(f"compile_commands[{idx}] missing arguments/command")
        if not argv:
            raise ValueError(f"compile_commands[{idx}] empty argv")
        if len(argv) > MAX_ARGV:
            raise ValueError(f"compile_commands[{idx}] exceeds MAX_ARGV ({MAX_ARGV})")
        for tok in argv:
            if not isinstance(tok, str) or not _is_safe_token(tok):
                raise ValueError(f"compile_commands[{idx}] rejected unsafe token: {tok!r}")
        src = entry.get("file", "")
        if not isinstance(src, str) or not _is_safe_token(src):
            raise ValueError(f"compile_commands[{idx}] rejected unsafe file: {src!r}")
        directory = entry.get("directory", "")
        if not isinstance(directory, str):
            raise ValueError(f"compile_commands[{idx}] directory must be a string")
        if directory and not _is_safe_token(directory):
            raise ValueError(f"compile_commands[{idx}] rejected unsafe directory: {directory!r}")
        prod_id = _classify_compiler(argv[0])
        is_release = any(a in _RELEASE_FLAGS for a in argv[1:])
        if (mode == "production" or is_release) and prod_id == "polycc-fastcheck-c":
            raise ValueError(
                f"compile_commands[{idx}] refuses experimental profile for production/release mode with unrecognized compiler {argv[0]!r}"
            )
        selected_profile = prod_id if (mode == "production" or is_release) else "polycc-fastcheck-c"
        fallback_used = selected_profile != "polycc-fastcheck-c"
        out.append({
            "index": idx,
            "file": src,
            "directory": directory,
            "detected_production_profile": prod_id,
            "selected_profile": selected_profile,
            "dev_check_only": not fallback_used,
            "production_fallback_id": prod_id,
            "argv": argv,
        })
    return out


def normalize_sarif(raw_text: str, tool_name: str = "nexus-polycc") -> dict[str, Any]:
    if "ftlc" in tool_name.lower():
        raise ValueError("tool_name must not use trademarked upstream brand")
    results: list[dict[str, Any]] = []
    for line in raw_text.splitlines():
        if ":" not in line:
            continue
        m = DIAG_RE.match(line.strip())
        if not m:
            continue
        sev_raw = m.group("sev").lower()
        level = SEVERITY_MAP[sev_raw]
        region: dict[str, Any] = {"startLine": int(m.group("line"))}
        if m.group("col"):
            region["startColumn"] = int(m.group("col"))
        results.append({
            "ruleId": f"{tool_name}/{level}",
            "level": level,
            "message": {"text": m.group("msg").strip()},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": posixpath.normpath(m.group("file").replace("\\", "/"))},
                    "region": region,
                }
            }],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": tool_name, "version": "0.1.0", "rules": []}},
            "results": results,
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="nexus-polycc Phase 1 profile & SARIF driver")
    mode_group = ap.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--audit-anti-thrash",
        metavar="PATH_OR_JSON",
        help="Run NXH-W12-04 static/trace anti-thrash & prefetch auditor on a file path or inline JSON",
    )
    mode_group.add_argument(
        "--upstream-063-ledger",
        action="store_true",
        help="Emit upstream 0.6.3 dev-check-only MIT + runtime-exception capability ledger JSON",
    )
    sub = ap.add_subparsers(dest="cmd", required=False)
    p_vp = sub.add_parser("validate-profiles")
    p_vp.add_argument("--all-profiles", action="store_true", help="Validate all 3 profile JSON files together")
    sub.add_parser("detect-host")
    p_cc = sub.add_parser("ingest-compile-commands")
    p_cc.add_argument("input", type=Path)
    p_cc.add_argument("--mode", choices=("dev-check", "production"), default="dev-check")
    p_sar = sub.add_parser("normalize-sarif")
    p_sar.add_argument("input", type=Path)
    p_060 = sub.add_parser("resolve-060-profile")
    p_060.add_argument("profile_id", choices=("cuda-dev-check", "openmp-c-cpp"))
    p_060.add_argument("--mode", choices=("dev-check", "production"), default="dev-check")
    p_062 = sub.add_parser("resolve-062-profile")
    p_062.add_argument("profile_id", choices=("ts-x64-windows-dev-check",))
    p_062.add_argument("--mode", choices=("dev-check", "production"), default="dev-check")
    p_scan = sub.add_parser("scan-body")
    p_scan.add_argument("input", type=Path)
    args = ap.parse_args()

    if args.audit_anti_thrash is not None or args.upstream_063_ledger:
        if args.cmd is not None:
            ap.error("cannot combine top-level flag with subcommand")
        here = str(Path(__file__).resolve().parent)
        if here not in sys.path:
            sys.path.insert(0, here)
        import wave_n11_upstream_063_and_anti_thrash as n11

        if args.upstream_063_ledger:
            print(json.dumps(n11.build_upstream_063_ledger(), indent=2))
            return 0
        try:
            report = n11.audit_anti_thrash_input(args.audit_anti_thrash)
        except ValueError as exc:
            print(json.dumps({"ok": False, "item": "NXH-W12-04", "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1

    if args.cmd is None:
        ap.error("one of --audit-anti-thrash, --upstream-063-ledger, or a subcommand is required")

    if args.cmd == "validate-profiles":
        if args.all_profiles:
            doc = load_all_profiles()
            print(json.dumps({"ok": True, "files": len(ALL_PROFILE_FILES), "profiles": len(doc["profiles"])}))
        else:
            doc = load_profiles()
            print(json.dumps({"ok": True, "profiles": len(doc["profiles"])}))
    elif args.cmd == "detect-host":
        doc = load_profiles()
        print(json.dumps(detect_host_compilers(doc), indent=2))
    elif args.cmd == "ingest-compile-commands":
        entries = json.loads(args.input.read_text(encoding="utf-8"))
        print(json.dumps(ingest_compile_commands(entries, mode=args.mode), indent=2))
    elif args.cmd == "normalize-sarif":
        raw = args.input.read_text(encoding="utf-8")
        print(json.dumps(normalize_sarif(raw), indent=2))
    elif args.cmd == "resolve-060-profile":
        print(json.dumps(resolve_dev_check_profile(args.profile_id, mode=args.mode), indent=2))
    elif args.cmd == "resolve-062-profile":
        print(json.dumps(resolve_dev_check_profile(args.profile_id, mode=args.mode), indent=2))
    elif args.cmd == "scan-body":
        raw = args.input.read_text(encoding="utf-8")
        print(json.dumps(scan_function_body_linear(raw), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
