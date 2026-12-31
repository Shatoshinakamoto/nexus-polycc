#!/usr/bin/env python3
"""nexus-polycc automated enterprise auditor (zero external dependencies).

Audits all 3 profile JSON registries (34 profiles total):
  - profiles/compiler-profiles-v1.json (16 profiles)
  - profiles/os-gpu-profiles-v1.json (8 profiles)
  - profiles/legacy-hdl-profiles-v1.json (10 profiles)

Checks enforced:
  1. Zero duplicate profile IDs across all 3 files combined (exact expected total: 34).
  2. Non-empty capability contract lists (`needs`, `fails`, `provide`) with non-empty strings.
  3. Dual-Compiler Hard Rule: every experimental profile has `default_enabled: false`,
     must not claim `production` role, sets `dev_check_only: true` whenever present,
     and resolves `production_fallback_id` to a non-experimental production profile.
  4. Trademark compliance: zero upstream trademark brand leaks in profile IDs, names,
     metadata fields, or tool outputs (plus negative guard check on `normalize_sarif`).
  5. Deterministic seeded fuzzing (100+ adversarial `compile_commands.json` inputs covering
     CWE-22 path traversal, CWE-78 command injection, and CWE-400 degenerate/oversized cases).
  6. Honest maturity reporting: 0 production-certified profiles today.

Capability contract:
  - needs: ["fs.read"]
  - fails: ["schema_violation", "duplicate_profile_id", "empty_capability_contract",
            "dual_compiler_violation", "brand_leak", "fuzz_escape"]
  - provide: ["audit.profiles.34", "audit.brand_leak", "audit.fuzz.compile_commands",
              "audit.summary.json"]
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

from bv2_bridge import check_bv2_ir_in_process
from polycc_driver import MAX_TOKEN_LEN, ingest_compile_commands, normalize_sarif, validate_profiles

REPO_ROOT = Path(__file__).resolve().parents[2]
PROFILE_REL_PATHS = (
    "profiles/compiler-profiles-v1.json",
    "profiles/os-gpu-profiles-v1.json",
    "profiles/legacy-hdl-profiles-v1.json",
)
EXPECTED_TOTAL_PROFILES = 34
REQUIRED_CAPABILITY_KEYS = ("needs", "fails", "provide")
_UPSTREAM_BRAND_TOKEN = "f" + "tlc"
DEFAULT_FUZZ_SEED = 20261231
DEFAULT_FUZZ_COUNT = 160
WARM_SLA_TARGET_MS = 250.0

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "schema_violation",
        "duplicate_profile_id",
        "empty_capability_contract",
        "dual_compiler_violation",
        "brand_leak",
        "fuzz_escape",
    ],
    "provide": [
        "audit.profiles.34",
        "audit.brand_leak",
        "audit.fuzz.compile_commands",
        "audit.summary.json",
    ],
}


def load_all_profiles(repo_root: Path = REPO_ROOT) -> list[tuple[str, dict[str, Any]]]:
    docs: list[tuple[str, dict[str, Any]]] = []
    for rel in PROFILE_REL_PATHS:
        path = repo_root / rel
        doc = json.loads(path.read_text(encoding="utf-8"))
        docs.append((Path(rel).name, doc))
    return docs


def _is_non_empty_str_list(val: Any) -> bool:
    return isinstance(val, list) and bool(val) and all(isinstance(x, str) and bool(x.strip()) for x in val)


def audit_profiles(
    docs: list[tuple[str, dict[str, Any]]],
    *,
    expected_total: int | None = EXPECTED_TOTAL_PROFILES,
) -> dict[str, Any]:
    errors: list[str] = []
    per_file: dict[str, int] = {}
    by_id: dict[str, dict[str, Any]] = {}
    id_origin: dict[str, str] = {}
    duplicate_ids: list[str] = []
    combined_profiles: list[dict[str, Any]] = []
    experimental_ids: list[str] = []
    production_ids: list[str] = []
    dev_check_only_explicit: list[str] = []
    dev_check_only_implied: list[str] = []

    for filename, doc in docs:
        if not isinstance(doc, dict):
            errors.append(f"{filename}: root document must be an object")
            continue
        if doc.get("schema") != "nexus.polycc.profiles.v1":
            errors.append(f"{filename}: schema must be 'nexus.polycc.profiles.v1'")
        if doc.get("project") != "nexus-polycc":
            errors.append(f"{filename}: project must be 'nexus-polycc'")
        profiles = doc.get("profiles")
        if not isinstance(profiles, list) or not profiles:
            errors.append(f"{filename}: profiles must be a non-empty list")
            continue
        per_file[filename] = len(profiles)
        for idx, p in enumerate(profiles):
            if not isinstance(p, dict):
                errors.append(f"{filename}[{idx}]: profile entry must be an object")
                continue
            pid = p.get("id")
            if not isinstance(pid, str) or not pid.strip():
                errors.append(f"{filename}[{idx}]: invalid profile id {pid!r}")
                continue
            if pid in by_id:
                duplicate_ids.append(pid)
                errors.append(f"{filename}: duplicate profile id {pid!r} (already in {id_origin[pid]})")
                continue
            by_id[pid] = p
            id_origin[pid] = filename
            combined_profiles.append(p)

            for key in REQUIRED_CAPABILITY_KEYS:
                if not _is_non_empty_str_list(p.get(key)):
                    errors.append(f"{filename}:{pid}: {key!r} must be a non-empty list of non-empty strings")

            roles = p.get("roles")
            if not _is_non_empty_str_list(roles):
                errors.append(f"{filename}:{pid}: 'roles' must be a non-empty list of non-empty strings")
                roles = []

            exp = p.get("experimental")
            if not isinstance(exp, bool):
                errors.append(f"{filename}:{pid}: 'experimental' must be a boolean")
                continue

            if exp:
                experimental_ids.append(pid)
                if p.get("default_enabled") is not False:
                    errors.append(f"{filename}:{pid}: experimental profile MUST set default_enabled: false")
                if "production" in roles:
                    errors.append(f"{filename}:{pid}: experimental profile MUST NOT claim 'production' role")
                if "dev_check_only" in p:
                    if p.get("dev_check_only") is True:
                        dev_check_only_explicit.append(pid)
                    else:
                        errors.append(f"{filename}:{pid}: experimental profile MUST set dev_check_only: true")
                else:
                    dev_check_only_implied.append(pid)
            else:
                production_ids.append(pid)
                if "production" not in roles:
                    errors.append(f"{filename}:{pid}: non-experimental profile should include 'production' role")

    for pid in experimental_ids:
        p = by_id[pid]
        fb = p.get("production_fallback_id")
        if not isinstance(fb, str) or fb not in by_id:
            errors.append(f"{id_origin[pid]}:{pid}: missing valid production_fallback_id ({fb!r})")
        elif by_id[fb].get("experimental") is not False:
            errors.append(f"{id_origin[pid]}:{pid}: production_fallback_id {fb!r} cannot be experimental")
        elif "production" not in by_id[fb].get("roles", []):
            errors.append(f"{id_origin[pid]}:{pid}: production_fallback_id {fb!r} must have 'production' role")

    total = len(by_id)
    if expected_total is not None and total != expected_total:
        errors.append(f"expected exactly {expected_total} unique profiles across all files, found {total}")

    if not errors:
        try:
            validate_profiles({
                "schema": "nexus.polycc.profiles.v1",
                "project": "nexus-polycc",
                "profiles": combined_profiles,
            })
        except ValueError as exc:
            errors.append(f"validate_profiles failed: {exc}")

    return {
        "ok": not errors,
        "total_profiles": total,
        "expected_total": expected_total,
        "per_file": per_file,
        "production_fallback_count": len(production_ids),
        "experimental_count": len(experimental_ids),
        "dev_check_only_explicit_count": len(dev_check_only_explicit),
        "dev_check_only_implied_ids": sorted(dev_check_only_implied),
        "duplicate_ids": sorted(set(duplicate_ids)),
        "errors": errors,
    }


def _walk_strings(obj: Any, path: str, out: list[tuple[str, str]]) -> None:
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _walk_strings(item, f"{path}[{idx}]", out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append((f"{path}.<key:{k}>", k))
            _walk_strings(v, f"{path}.{k}", out)


def _sample_tool_outputs() -> list[tuple[str, str]]:
    sarif = normalize_sarif(
        "src/kernel.c:12:4: warning: unused parameter 'ctx'\n"
        "src/mm.c:88: error: incompatible pointer type"
    )
    ingested = ingest_compile_commands([
        {"directory": "/work", "file": "src/main.c", "arguments": ["clang", "-std=c23", "-c", "src/main.c"]},
        {"directory": "/work", "file": "src/opt.c", "arguments": ["gcc", "-O3", "-DNDEBUG", "-c", "src/opt.c"]},
    ])
    sample_bv2 = {
        "schema": "bloodv2.ir.v1",
        "module": "audit_mod",
        "functions": [{
            "name": "entry_fn",
            "needs": [],
            "fails": [],
            "params": [],
            "return_type": "i64",
            "body": {"kind": "int", "value": 42},
        }],
        "entry": {"function": "entry_fn", "args": []},
    }
    bv2_dev = check_bv2_ir_in_process(sample_bv2, release_mode=False)
    bv2_rel = check_bv2_ir_in_process(sample_bv2, release_mode=True)
    return [
        ("tool:normalize_sarif", json.dumps(sarif)),
        ("tool:ingest_compile_commands", json.dumps(ingested)),
        ("tool:bv2_bridge_dev", json.dumps(bv2_dev)),
        ("tool:bv2_bridge_release", json.dumps(bv2_rel)),
    ]


def scan_brand_leaks(docs: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    leaks: list[str] = []
    scanned_profiles = 0
    for filename, doc in docs:
        if not isinstance(doc, dict):
            continue
        fields: list[tuple[str, str]] = []
        for top_key in ("schema", "project", "dual_compiler_rule"):
            if top_key in doc:
                _walk_strings(doc[top_key], f"{filename}.{top_key}", fields)
        for p in doc.get("profiles", []):
            if not isinstance(p, dict):
                continue
            scanned_profiles += 1
            pid = p.get("id", "<unknown>")
            _walk_strings(p, f"{filename}:{pid}", fields)
        for fpath, text in fields:
            if _UPSTREAM_BRAND_TOKEN in text.lower():
                leaks.append(f"brand leak detected at {fpath}")

    tool_outputs = _sample_tool_outputs()
    for label, serialized in tool_outputs:
        if _UPSTREAM_BRAND_TOKEN in serialized.lower():
            leaks.append(f"brand leak detected in {label}")

    negative_guard_ok = True
    for bad_name in (_UPSTREAM_BRAND_TOKEN.upper(), f"my-{_UPSTREAM_BRAND_TOKEN}-fork"):
        try:
            normalize_sarif("a.c:1: warning: test", tool_name=bad_name)
            negative_guard_ok = False
            leaks.append("normalize_sarif negative brand guard failed to reject upstream trademark")
        except ValueError:
            pass

    return {
        "ok": (not leaks) and negative_guard_ok,
        "brand_policy": "upstream-trademark-clean",
        "scanned_profiles": scanned_profiles,
        "scanned_tool_outputs": len(tool_outputs),
        "negative_guard_ok": negative_guard_ok,
        "leaks": leaks,
    }


def _generate_adversarial_cases(seed: int, count: int) -> list[tuple[str, dict[str, Any]]]:
    rng = random.Random(seed)
    traversal_tokens = [
        "../secret.c",
        "..\\secret.c",
        "src/../../etc/passwd",
        "src\\..\\..\\windows\\system32\\cmd.exe",
        "-I../include",
        "-Isrc/../../sys",
        "-o../../escape.o",
        "a/../b.c",
        "foo/..",
        "../" * 16 + "passwd",
    ]
    metachars = [
        "; id",
        ";rm -rf /",
        "| cat /etc/passwd",
        "|| whoami",
        "&& echo pwn",
        "& dir",
        "`id`",
        "$(whoami)",
        "${HOME}",
        "\nid",
        "\rwhoami",
        "\x00.h",
        "> /tmp/out",
        "< /etc/hosts",
        '"quoted;cmd"',
        "'single;cmd'",
        "@/tmp/resp.rsp",
        "*.c",
        "?.c",
        "~root",
        "!bang",
    ]
    compilers = ["clang", "gcc", "cl.exe", "cc"]
    base_cases: list[tuple[str, dict[str, Any]]] = [
        # CWE-22 path traversal in argv and file
        ("cwe22_traversal_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "../secret.c"]}),
        ("cwe22_traversal_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["gcc", "-Isrc/../../sys", "src/ok.c"]}),
        ("cwe22_traversal_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "-o..\\pwn.o", "src/ok.c"]}),
        ("cwe22_traversal_file", {"directory": "/work", "file": "../secret.c", "arguments": ["clang", "src/ok.c"]}),
        ("cwe22_traversal_file", {"directory": "/work", "file": "a\\..\\b.c", "arguments": ["gcc", "src/ok.c"]}),
        # CWE-78 command injection in argv, file, and command string
        ("cwe78_shell_metachar_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "a.c;whoami"]}),
        ("cwe78_shell_metachar_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["gcc", "$(id)", "a.c"]}),
        ("cwe78_shell_metachar_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "a.c\x00.c"]}),
        ("cwe78_shell_metachar_argv", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "a.c\nrm"]}),
        ("cwe78_shell_metachar_file", {"directory": "/work", "file": "a.c|id", "arguments": ["clang", "src/ok.c"]}),
        ("cwe78_shell_metachar_file", {"directory": "/work", "file": "`evil`.c", "arguments": ["gcc", "src/ok.c"]}),
        ("cwe78_command_string", {"directory": "/work", "file": "src/ok.c", "command": 'clang "unterminated'}),
        ("cwe78_command_string", {"directory": "/work", "file": "src/ok.c", "command": "clang src/ok.c && whoami"}),
        ("cwe78_command_string", {"directory": "/work", "file": "src/ok.c", "command": "gcc ../escape.c -c"}),
        # CWE-400 degenerate / malformed / oversized inputs rejected by current driver
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": []}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", ""]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", " " * 128]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "\t" * 64]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", "A" * 4096 + "\x00"]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c"}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", 12345]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "arguments": ["clang", None]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "", "arguments": ["clang", "src/ok.c"]}),
        ("cwe400_degenerate", {"directory": "/work", "file": "src/ok.c", "command": 'clang "' + ("x" * 512)}),
    ]

    cases = list(base_cases)
    while len(cases) < count:
        cc = rng.choice(compilers)
        kind = rng.choice((
            "cwe22_traversal_argv",
            "cwe22_traversal_file",
            "cwe78_shell_metachar_argv",
            "cwe78_shell_metachar_file",
            "cwe78_command_string",
            "cwe400_degenerate",
        ))
        if kind == "cwe22_traversal_argv":
            tok = rng.choice(traversal_tokens)
            if rng.random() < 0.5:
                tok = f"prefix_{rng.randint(0, 99)}/{tok}"
            cases.append((kind, {"directory": "/work", "file": "src/ok.c", "arguments": [cc, "-c", tok]}))
        elif kind == "cwe22_traversal_file":
            fval = rng.choice(traversal_tokens)
            cases.append((kind, {"directory": "/work", "file": fval, "arguments": [cc, "-c", "src/ok.c"]}))
        elif kind == "cwe78_shell_metachar_argv":
            payload = rng.choice(metachars)
            stem = f"arg{rng.randint(0, 999)}"
            cases.append((kind, {"directory": "/work", "file": "src/ok.c", "arguments": [cc, f"-D{stem}={payload}", "src/ok.c"]}))
        elif kind == "cwe78_shell_metachar_file":
            payload = rng.choice(metachars)
            cases.append((kind, {"directory": "/work", "file": f"src/f{rng.randint(0, 999)}{payload}", "arguments": [cc, "-c", "src/ok.c"]}))
        elif kind == "cwe78_command_string":
            if rng.random() < 0.5:
                payload = rng.choice(metachars + traversal_tokens)
                cmd = f"{cc} -std=c23 src/ok.c {payload}"
            else:
                cmd = f'{cc} "unclosed_{rng.randint(0, 999)}'
            cases.append((kind, {"directory": "/work", "file": "src/ok.c", "command": cmd}))
        else:
            mode = rng.randrange(4)
            if mode == 0:
                tok = rng.choice((" ", "\t", "\n", "\r", "\x00")) * rng.randint(1, 256)
                cases.append((kind, {"directory": "/work", "file": "src/ok.c", "arguments": [cc, tok]}))
            elif mode == 1:
                tok = ("a" * rng.randint(1024, 4096)) + rng.choice((";", "\x00", "|", "`"))
                cases.append((kind, {"directory": "/work", "file": "src/ok.c", "arguments": [cc, tok]}))
            elif mode == 2:
                tok = ("../" * rng.randint(4, 32)) + "target.c"
                cases.append((kind, {"directory": "/work", "file": tok, "arguments": [cc, "src/ok.c"]}))
            else:
                bad_tok: Any = rng.choice((None, 42, {"k": "v"}, ["nested"]))
                cases.append((kind, {"directory": "/work", "file": "src/ok.c", "arguments": [cc, bad_tok]}))
    return cases[:count]


def run_deterministic_fuzz(seed: int = DEFAULT_FUZZ_SEED, count: int = DEFAULT_FUZZ_COUNT) -> dict[str, Any]:
    t0 = time.perf_counter()
    cases = _generate_adversarial_cases(seed, count)
    categories: dict[str, int] = {}
    rejected = 0
    slipped: list[dict[str, Any]] = []
    unexpected_errors: list[dict[str, Any]] = []

    for idx, (category, entry) in enumerate(cases):
        categories[category] = categories.get(category, 0) + 1
        try:
            ingest_compile_commands([entry], mode="dev-check")
            slipped.append({"index": idx, "category": category})
        except ValueError:
            rejected += 1
        except Exception as exc:  # pragma: no cover - defensive guard
            unexpected_errors.append({"index": idx, "category": category, "error": f"{type(exc).__name__}: {exc}"})

    benign_controls = [
        {"directory": "/work", "file": "src/main.c", "arguments": ["clang", "-std=c23", "-c", "src/main.c"]},
        {"directory": "/work", "file": "src/opt.c", "arguments": ["gcc", "-O3", "-DNDEBUG", "-c", "src/opt.c"]},
        {"directory": "/work", "file": "src/a..b.c", "arguments": ["clang", "-Wall", "-c", "src/a..b.c"]},
    ]
    benign_controls_ok = True
    try:
        res = ingest_compile_commands(benign_controls, mode="dev-check")
        benign_controls_ok = (
            len(res) == 3
            and res[0]["selected_profile"] == "polycc-fastcheck-c"
            and res[1]["selected_profile"] == "gcc-production"
            and res[2]["dev_check_only"] is True
        )
    except ValueError:
        benign_controls_ok = False

    # Linear-time probe on valid-charset max-length token to confirm no regex ReDoS, plus cap check.
    probe_start = time.perf_counter()
    ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ["clang", "A" * MAX_TOKEN_LEN]}])
    redos_probe_ms = round((time.perf_counter() - probe_start) * 1000.0, 3)
    oversized_rejected = False
    try:
        ingest_compile_commands([{"directory": "/work", "file": "src/main.c", "arguments": ["clang", "A" * (MAX_TOKEN_LEN + 1)]}])
    except ValueError:
        oversized_rejected = True

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    ok = (
        rejected == len(cases)
        and not slipped
        and not unexpected_errors
        and benign_controls_ok
        and oversized_rejected
        and redos_probe_ms < WARM_SLA_TARGET_MS
    )
    return {
        "ok": ok,
        "seed": seed,
        "total_cases": len(cases),
        "rejected_cases": rejected,
        "slipped_cases": slipped,
        "unexpected_errors": unexpected_errors,
        "benign_controls_ok": benign_controls_ok,
        "oversized_token_rejected": oversized_rejected,
        "categories": categories,
        "cwe400_redos_probe_ms": redos_probe_ms,
        "hardening_backlog": [],
        "duration_ms": duration_ms,
    }


def measure_warm_in_process_latency(iterations: int = 10) -> dict[str, Any]:
    sample = {
        "schema": "bloodv2.ir.v1",
        "module": "perf_probe",
        "functions": [{
            "name": "probe",
            "needs": [],
            "fails": [],
            "params": [],
            "return_type": "i64",
            "body": {"kind": "int", "value": 1},
        }],
        "entry": {"function": "probe", "args": []},
    }
    # Cold warmup call excluded from warm distribution.
    check_bv2_ir_in_process(sample, release_mode=False)
    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        check_bv2_ir_in_process(sample, release_mode=False)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    samples_ms.sort()
    p95_idx = min(len(samples_ms) - 1, max(0, int(round(0.95 * (len(samples_ms) - 1)))))
    p95_ms = round(samples_ms[p95_idx], 3)
    return {
        "scope": "in_process_bv2_ir_only",
        "iterations": iterations,
        "warm_p95_ms": p95_ms,
        "sla_target_ms": WARM_SLA_TARGET_MS,
        "within_sla": p95_ms < WARM_SLA_TARGET_MS,
        "note": "Whole-program C/C++ corpus warm-check SLA remains planned.",
    }


def run_enterprise_audit(
    repo_root: Path = REPO_ROOT,
    *,
    seed: int = DEFAULT_FUZZ_SEED,
    fuzz_count: int = DEFAULT_FUZZ_COUNT,
) -> dict[str, Any]:
    docs = load_all_profiles(repo_root)
    profiles = audit_profiles(docs, expected_total=EXPECTED_TOTAL_PROFILES)
    brand_scan = scan_brand_leaks(docs)
    fuzz = run_deterministic_fuzz(seed=seed, count=fuzz_count)
    latency_probe = measure_warm_in_process_latency()
    ok = profiles["ok"] and brand_scan["ok"] and fuzz["ok"]
    return {
        "schema": "nexus.polycc.enterprise_audit.v1",
        "project": "nexus-polycc",
        "ok": ok,
        "capability_contract": CAPABILITY_CONTRACT,
        "profiles": profiles,
        "brand_scan": brand_scan,
        "fuzz": fuzz,
        "latency_probe": latency_probe,
        "maturity": {
            "schema_validated_profiles": profiles["total_profiles"],
            "experimental_dev_check_only_profiles": profiles["experimental_count"],
            "production_fallback_profiles": profiles["production_fallback_count"],
            "production_certified_profiles": 0,
            "planned_gates": [
                "real_project_differential_replay",
                "abi_object_format_parity",
                "dwarf_pdb_debug_fidelity",
                "offline_sarif_json_schema_validation",
                "slsa_l3_provenance",
                "corpus_warm_check_sla",
            ],
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="nexus-polycc automated enterprise profile & fuzz auditor")
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT, help="Path to nexus-polycc repository root")
    ap.add_argument("--seed", type=int, default=DEFAULT_FUZZ_SEED, help="Deterministic PRNG seed for fuzzing")
    ap.add_argument("--fuzz-count", type=int, default=DEFAULT_FUZZ_COUNT, help="Number of adversarial fuzz cases")
    args = ap.parse_args(argv)
    if args.fuzz_count < 100:
        print(json.dumps({"ok": False, "error": "fuzz-count must be >= 100"}, indent=2))
        return 1
    summary = run_enterprise_audit(args.repo_root, seed=args.seed, fuzz_count=args.fuzz_count)
    print(json.dumps(summary, indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
