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
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_vp = sub.add_parser("validate-profiles")
    p_vp.add_argument("--all-profiles", action="store_true", help="Validate all 3 profile JSON files together")
    sub.add_parser("detect-host")
    p_cc = sub.add_parser("ingest-compile-commands")
    p_cc.add_argument("input", type=Path)
    p_cc.add_argument("--mode", choices=("dev-check", "production"), default="dev-check")
    p_sar = sub.add_parser("normalize-sarif")
    p_sar.add_argument("input", type=Path)
    args = ap.parse_args()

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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
