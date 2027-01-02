#!/usr/bin/env python3
"""NXH-W7-08: Declarative opt-in dev-check lane picker descriptor for nexus-polycc.

Exposes desktop/IDE picker metadata (CCR-2, CCR-3) for every `dev_check_only` /
experimental compiler profile while enforcing the Dual-Compiler Hard Rule:
  - Every lane is strictly `default_enabled: false`, `dev_check_only: true`,
    and `release_eligible: false`.
  - Production/release selection fails closed and cross-checks against
    `slsa_sbom_gate.py` so both policy layers agree on every refused lane.
  - Emits zero upstream trademark strings (checked via `slsa_sbom_gate`).

Strictly read-only stdlib module: zero subprocesses, zero file writes, zero network I/O.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402
import upstream_062_guards  # noqa: E402

SCHEMA_V1 = "nexus.polycc.dev_check_picker.v1"
ALLOWED_MODES = ("dev-check", "production", "release")
ALLOWED_PURPOSES = ("check", "release-attestation", "release-build")

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "dev_check_only_profile_refused",
        "production_mode_refused",
        "release_attestation_refused",
        "invalid_profile_policy",
        "policy_drift_detected",
        "unknown_profile",
        "trademark_leak",
    ],
    "provide": [
        "picker.dev_check_lanes.v1",
        "policy.dual_compiler_guard",
    ],
}

_LABEL_BY_ID: dict[str, str] = {
    "asic-verilator-sv": "ASIC / SystemVerilog Lint (Dev Check)",
    "bloodv2-bv2ir": "BloodV2 IR Lowering (Dev Check)",
    "cosmocc-ape": "Cosmopolitan APE C (Dev Check)",
    "cranelift-fast-ir": "Cranelift Fast IR (Dev Check)",
    "cuda-dev-check": "CUDA Syntax & Flag Check (Dev Check)",
    "cuda-nvcc-ptx": "CUDA / PTX Dev Check",
    "formal-compcert-c": "CompCert Formal C Check (Dev Check)",
    "fpc-pascal": "Free Pascal Check (Dev Check)",
    "gfortran-hpc": "GFortran HPC Check (Dev Check)",
    "ghdl-vhdl": "GHDL VHDL Check (Dev Check)",
    "gnat-ada-spark": "GNAT Ada / SPARK Check (Dev Check)",
    "gnucobol-legacy": "GnuCOBOL Legacy Check (Dev Check)",
    "godot-gdscript": "Godot GDScript Check (Dev Check)",
    "iverilog-sim": "Icarus Verilog Check (Dev Check)",
    "nasm-x86_64": "NASM x86-64 Check (Dev Check)",
    "nvcc-gpu-dev": "NVCC GPU Check (Dev Check)",
    "openmp-c-cpp": "OpenMP C/C++ Syntax Check (Dev Check)",
    "os-kernel-freestanding": "OS Kernel Freestanding C (Dev Check)",
    "polycc-fastcheck-c": "Fast C/C++ Check (Dev Check)",
    "qbe-fast-ir": "QBE Fast IR (Dev Check)",
    "rocm-hip-tilelang": "ROCm HIP / TileLang Check (Dev Check)",
    "sdcc-embedded": "SDCC Embedded C Check (Dev Check)",
    "ts-x64-windows-dev-check": "TypeScript Windows x64 Fast Check (Dev Check)",
    "ue5-hlsl-shader": "UE5 HLSL Shader Check (Dev Check)",
    "verilator-hdl-dev": "Verilator HDL Lint (Dev Check)",
    "wasm-emscripten": "WebAssembly Emscripten Check (Dev Check)",
    "webgpu-wgsl": "WebGPU WGSL Check (Dev Check)",
    "zig-dev": "Zig Check (Dev Check)",
}


def _display_label(profile_id: str) -> str:
    if profile_id in _LABEL_BY_ID:
        return _LABEL_BY_ID[profile_id]
    words = [part.upper() if part in ("c", "cpp", "ir", "hdl", "gpu", "ts", "x64") else part.capitalize() for part in profile_id.split("-")]
    return " ".join(words) + " (Dev Check)"


def _is_dev_check_profile(prof: dict[str, Any]) -> bool:
    return bool(prof.get("dev_check_only") is True or prof.get("experimental") is True)


def _catalog_for(
    profiles_doc: dict[str, Any] | None,
    catalog: dict[str, dict[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    if catalog is not None:
        return catalog
    if profiles_doc is not None:
        return {p["id"]: dict(p) for p in profiles_doc["profiles"]}
    return slsa_sbom_gate.load_profile_catalog()


def _verify_slsa_blocks_profile(profile_id: str, catalog: dict[str, dict[str, Any]]) -> str:
    """Confirm `slsa_sbom_gate` refuses release attestation for `profile_id`."""
    try:
        slsa_sbom_gate.validate_release_profile(profile_id, catalog=catalog)
    except ValueError as exc:
        return str(exc)
    raise ValueError(
        f"policy drift detected: slsa_sbom_gate unexpectedly allowed dev-check profile {profile_id!r}"
    )


def _enforce_picker_invariants(prof: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> None:
    pid = prof["id"]
    if prof.get("default_enabled") is not False:
        raise ValueError(f"picker policy violation: profile {pid!r} MUST set default_enabled: false")
    if prof.get("dev_check_only") is not True:
        raise ValueError(f"picker policy violation: profile {pid!r} MUST set dev_check_only: true")
    if prof.get("experimental") is not True:
        raise ValueError(f"picker policy violation: profile {pid!r} MUST set experimental: true")
    if prof.get("release_eligible") is True:
        raise ValueError(f"picker policy violation: profile {pid!r} MUST NOT set release_eligible: true")
    roles = prof.get("roles", [])
    if not isinstance(roles, list) or "production" in roles:
        raise ValueError(f"picker policy violation: profile {pid!r} MUST NOT claim 'production' role")
    fb = prof.get("production_fallback_id")
    if not isinstance(fb, str) or fb not in by_id or _is_dev_check_profile(by_id[fb]):
        raise ValueError(f"picker policy violation: profile {pid!r} lacks non-experimental production_fallback_id")


def build_upstream_062_guards_summary() -> dict[str, Any]:
    """Summarize live 0.6.2 clean-room guard constants from `upstream_062_guards.py`."""
    return {
        "source_module": "tools/polycc_profiles/upstream_062_guards.py",
        "baseline_sync_commit": "af021ce8d042",
        "conditional_regions": {
            "begin_marker": upstream_062_guards.CUDA_BEGIN,
            "else_marker": upstream_062_guards.CUDA_ELSE,
            "end_marker": upstream_062_guards.CUDA_END,
            "max_region_bytes": upstream_062_guards.MAX_REGION_BYTES,
            "nesting_allowed": False,
        },
        "http_tls_x509_limits": {
            "shed_capacity_bytes": upstream_062_guards.SHED_CAPACITY_BYTES,
            "evict_conn_bytes": upstream_062_guards.EVICT_CONN_BYTES,
            "min_transfer_rate_ms_per_byte": upstream_062_guards.MIN_TRANSFER_RATE_MS_PER_BYTE,
            "min_transfer_rate_bytes_per_sec": 1000 // upstream_062_guards.MIN_TRANSFER_RATE_MS_PER_BYTE,
            "header_entry_overhead_bytes": upstream_062_guards.HEADER_ENTRY_OVERHEAD_BYTES,
            "max_interim_responses": upstream_062_guards.MAX_INTERIM_RESPONSES,
            "tls_record_overhead_divisor": upstream_062_guards.TLS_RECORD_OVERHEAD_DIVISOR,
            "tls_record_fixed_overhead": upstream_062_guards.TLS_RECORD_FIXED_OVERHEAD,
            "x509_max_work_budget": upstream_062_guards.X509_MAX_WORK_BUDGET,
            "x509_rule_base_cost": upstream_062_guards.X509_RULE_BASE_COST,
        },
        "pattern_guards": {
            "max_mandatory_literal_len": upstream_062_guards.MAX_MANDATORY_LITERAL_LEN,
            "start_anchor_check": True,
            "superlinear_reject": True,
        },
        "helpers": [
            "has_build_regions",
            "names_build_marker",
            "render_cuda_region_text",
            "compute_connection_memory_bytes",
            "should_shed_buffer",
            "should_evict_connection",
            "extend_transfer_deadline_ms",
            "check_deadline_remaining_ms",
            "reserve_tls_output_capacity",
            "InterimResponseCounter",
            "name_under_ascii_ci",
            "X509ConstraintBudget",
            "is_start_anchored_pattern",
            "extract_mandatory_literal",
        ],
    }


def _build_option(
    prof: dict[str, Any],
    *,
    by_id: dict[str, dict[str, Any]],
    catalog: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    _enforce_picker_invariants(prof, by_id)
    pid = prof["id"]
    slsa_refusal = _verify_slsa_blocks_profile(pid, catalog)
    fb_id = prof["production_fallback_id"]
    option: dict[str, Any] = {
        "id": pid,
        "label": _display_label(pid),
        "family": str(prof.get("family", "")),
        "roles": list(prof.get("roles", [])),
        "ui_control": "toggle",
        "default_enabled": False,
        "dev_check_only": True,
        "experimental": True,
        "release_eligible": False,
        "selectable_in_dev_check": True,
        "selectable_in_production": False,
        "production_fallback_id": fb_id,
        "production_compiler_required": str(prof.get("production_compiler_required", fb_id)),
        "binary_names": list(prof.get("binary_names", [])),
        "object_formats": list(prof.get("object_formats", [])),
        "debug_formats": list(prof.get("debug_formats", [])),
        "slsa_release_blocked": True,
        "slsa_refusal_reason": slsa_refusal,
        "needs": list(prof.get("needs", [])),
        "fails": list(prof.get("fails", [])),
        "provide": list(prof.get("provide", [])),
    }
    if "requires_sha256_verify" in prof:
        option["requires_sha256_verify"] = bool(prof["requires_sha256_verify"])
    if "portable_avx2_required" in prof:
        option["portable_avx2_required"] = bool(prof["portable_avx2_required"])
    return option


def build_picker_descriptor(
    profiles_doc: dict[str, Any] | None = None,
    *,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the declarative opt-in dev-check lane picker descriptor (JSON-ready)."""
    doc = polycc_driver.load_all_profiles_with_062() if profiles_doc is None else profiles_doc
    polycc_driver.validate_profiles(doc)
    cat = _catalog_for(profiles_doc, catalog)
    by_id = {p["id"]: p for p in doc["profiles"]}

    dev_profiles = sorted((p for p in doc["profiles"] if _is_dev_check_profile(p)), key=lambda p: p["id"])
    options = [_build_option(prof, by_id=by_id, catalog=cat) for prof in dev_profiles]

    descriptor: dict[str, Any] = {
        "schema": SCHEMA_V1,
        "project": "nexus-polycc",
        "capability_contract": CAPABILITY_CONTRACT,
        "ui_hint": {
            "control": "picker",
            "default_selection": [],
            "requires_explicit_opt_in": True,
            "cli_only": False,
        },
        "dual_compiler_rule": (
            "All dev_check_only and experimental lanes default to disabled, are ineligible "
            "for production builds or release attestation, and fall back to their "
            "non-experimental production_fallback_id."
        ),
        "total_catalog_profiles": len(doc["profiles"]),
        "dev_check_profile_count": len(options),
        "production_profile_count": len(doc["profiles"]) - len(options),
        "all_default_disabled": all(opt["default_enabled"] is False for opt in options),
        "all_release_ineligible": all(opt["release_eligible"] is False for opt in options),
        "all_slsa_blocked": all(opt["slsa_release_blocked"] is True for opt in options),
        "upstream_062_guards": build_upstream_062_guards_summary(),
        "options": options,
    }
    leaks = slsa_sbom_gate.find_trademark_violations(descriptor, label="dev_check_picker")
    if leaks:
        raise ValueError("; ".join(leaks))
    return descriptor


def validate_picker_selection(
    profile_id: str,
    *,
    mode: str = "dev-check",
    purpose: str = "check",
    profiles_doc: dict[str, Any] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate a picker selection; fail closed on production/release usage and verify SLSA parity."""
    if not isinstance(profile_id, str) or not profile_id:
        raise ValueError("profile_id must be a non-empty string")
    if mode not in ALLOWED_MODES:
        raise ValueError(f"invalid mode: {mode!r} (expected one of {ALLOWED_MODES})")
    if purpose not in ALLOWED_PURPOSES:
        raise ValueError(f"invalid purpose: {purpose!r} (expected one of {ALLOWED_PURPOSES})")

    doc = polycc_driver.load_all_profiles_with_062() if profiles_doc is None else profiles_doc
    polycc_driver.validate_profiles(doc)
    cat = _catalog_for(profiles_doc, catalog)
    by_id = {p["id"]: p for p in doc["profiles"]}

    if profile_id not in by_id:
        raise ValueError(f"unknown profile id: {profile_id!r}")
    prof = by_id[profile_id]
    if not _is_dev_check_profile(prof):
        raise ValueError(f"profile {profile_id!r} is not a dev_check_only experimental picker lane")

    _enforce_picker_invariants(prof, by_id)
    slsa_refusal = _verify_slsa_blocks_profile(profile_id, cat)

    if mode != "dev-check" or purpose != "check":
        fb_id = prof["production_fallback_id"]
        prod_req = str(prof.get("production_compiler_required", fb_id))
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: dev_check_only profile {profile_id!r} "
            f"cannot be enabled for mode={mode!r}, purpose={purpose!r}; "
            f"use production fallback {fb_id!r} / {prod_req!r} ({slsa_refusal})"
        )

    resolved = polycc_driver.resolve_dev_check_profile(profile_id, mode="dev-check", profiles_doc=doc)
    result = {
        "ok": True,
        "profile_id": resolved["profile_id"],
        "mode": mode,
        "purpose": purpose,
        "default_enabled": False,
        "dev_check_only": True,
        "experimental": True,
        "release_eligible": False,
        "slsa_release_blocked": True,
        "slsa_refusal_reason": slsa_refusal,
        "production_fallback_id": resolved["production_fallback_id"],
        "production_compiler_required": resolved["production_compiler_required"],
        "needs": resolved["needs"],
        "fails": resolved["fails"],
        "provide": resolved["provide"],
    }
    leaks = slsa_sbom_gate.find_trademark_violations(result, label="dev_check_selection")
    if leaks:
        raise ValueError("; ".join(leaks))
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="NXH-W7-08 declarative opt-in dev-check lane picker for nexus-polycc"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--json", action="store_true", help="Emit the full picker descriptor JSON.")
    group.add_argument("--validate", metavar="PROFILE_ID", help="Validate selecting a dev-check lane.")
    parser.add_argument("--mode", choices=ALLOWED_MODES, default="dev-check")
    parser.add_argument("--purpose", choices=ALLOWED_PURPOSES, default="check")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(argv)

    indent = None if args.compact else 2
    try:
        if args.json:
            payload = build_picker_descriptor()
        else:
            payload = validate_picker_selection(args.validate, mode=args.mode, purpose=args.purpose)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=indent))
        return 1

    print(json.dumps(payload, indent=indent))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
