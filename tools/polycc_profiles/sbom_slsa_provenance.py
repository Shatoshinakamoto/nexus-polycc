#!/usr/bin/env python3
"""PCC-ENT-15: CycloneDX 1.5, SPDX 3.0 SBOM & SLSA v1.0 provenance generator (stdlib only).

Pairs with `brand_leak_gate.scan_profiles()` and enforces the Dual-Compiler Hard Rule:
  - Experimental / `dev_check_only` profiles are HARD-BLOCKED from receiving SLSA release provenance.
  - Emitted statements honestly declare `attestation_tier: "unsigned_local_statement_v1"`
    (CI ephemeral OIDC signing for SLSA L3 remains pending).
  - Zero trademark brand leaks in SBOM/provenance identity fields.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from brand_leak_gate import scan_profiles
from polycc_driver import load_all_profiles

REPO_ROOT = Path(__file__).resolve().parents[2]
_UPSTREAM_BRAND = "f" + "tlc"
_DEFAULT_TIMESTAMP = "2027-01-01T00:00:00Z"
_HEX64_CHARS = frozenset("0123456789abcdef")

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "brand_leak",
        "experimental_release_attestation",
        "invalid_sbom",
        "invalid_slsa",
        "missing_digest",
    ],
    "provide": [
        "sbom.cyclonedx.1.5",
        "sbom.spdx.3.0",
        "slsa.provenance.v1.0",
        "gate.brand_and_supply_chain",
    ],
}

DEFAULT_INPUT_FILES = (
    "profiles/compiler-profiles-v1.json",
    "profiles/os-gpu-profiles-v1.json",
    "profiles/legacy-hdl-profiles-v1.json",
    "profiles/bv2-to-polycc-c23-v1.json",
    "tools/polycc_profiles/polycc_driver.py",
    "tools/polycc_profiles/brand_leak_gate.py",
)


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX64_CHARS for ch in val.lower())


def _hash_files(repo_root: Path, rel_paths: tuple[str, ...]) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for rel in sorted(rel_paths):
        p = repo_root / rel
        if not p.is_file():
            continue
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        items.append({"path": rel.replace("\\", "/"), "sha256": digest, "bytes": str(len(raw))})
    return items


def _check_brand_clean_value(value: Any, label: str) -> list[str]:
    if isinstance(value, str) and _UPSTREAM_BRAND in value.lower():
        return [f"brand leak in {label}: {value!r}"]
    return []


def generate_cyclonedx_15(
    *,
    repo_root: Path = REPO_ROOT,
    input_files: tuple[str, ...] = DEFAULT_INPUT_FILES,
    version: str = "0.1.0",
    timestamp: str = _DEFAULT_TIMESTAMP,
) -> dict[str, Any]:
    hashed = _hash_files(repo_root, input_files)
    seed_str = "|".join(f"{h['path']}:{h['sha256']}" for h in hashed)
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'nexus-polycc:' + seed_str)}"
    components = [
        {
            "type": "file",
            "bom-ref": f"pkg:generic/nexus-polycc/{h['path']}@{version}",
            "name": h["path"],
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": h["sha256"]}],
            "licenses": [{"license": {"id": "MIT"}}],
        }
        for h in hashed
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "nexus-polycc",
                "version": version,
                "licenses": [{"license": {"id": "MIT"}}],
            },
        },
        "components": components,
    }


def validate_cyclonedx_15(doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must be 'CycloneDX'")
    if doc.get("specVersion") != "1.5":
        errs.append("specVersion must be '1.5'")
    meta_comp = doc.get("metadata", {}).get("component", {}) if isinstance(doc.get("metadata"), dict) else {}
    cname = meta_comp.get("name", "")
    if not cname:
        errs.append("metadata.component.name missing")
    errs.extend(_check_brand_clean_value(cname, "cyclonedx.metadata.component.name"))
    comps = doc.get("components")
    if not isinstance(comps, list) or not comps:
        errs.append("components must be a non-empty list")
        return errs
    for idx, comp in enumerate(comps):
        hashes = comp.get("hashes", [])
        if not hashes or hashes[0].get("alg") != "SHA-256" or not _is_sha256_hex(hashes[0].get("content")):
            errs.append(f"components[{idx}] missing valid SHA-256 digest")
        errs.extend(_check_brand_clean_value(comp.get("name", ""), f"cyclonedx.components[{idx}].name"))
    return errs


def generate_spdx_30(
    *,
    repo_root: Path = REPO_ROOT,
    input_files: tuple[str, ...] = DEFAULT_INPUT_FILES,
    version: str = "0.1.0",
    timestamp: str = _DEFAULT_TIMESTAMP,
) -> dict[str, Any]:
    hashed = _hash_files(repo_root, input_files)
    doc_id = f"https://nexus-polycc.invalid/spdx/3.0/nexus-polycc-{version}"
    creation_id = f"{doc_id}#creationInfo"
    pkg_id = f"{doc_id}#package-nexus-polycc"
    graph: list[dict[str, Any]] = [
        {
            "type": "CreationInfo",
            "@id": creation_id,
            "specVersion": "3.0.0",
            "created": timestamp,
            "createdBy": ["nexus-polycc-supply-chain-gate"],
        },
        {
            "type": "software_Package",
            "spdxId": pkg_id,
            "creationInfo": creation_id,
            "name": "nexus-polycc",
            "packageVersion": version,
        },
    ]
    file_ids: list[str] = []
    for h in hashed:
        fid = f"{doc_id}#file-{h['sha256'][:16]}"
        file_ids.append(fid)
        graph.append({
            "type": "software_File",
            "spdxId": fid,
            "creationInfo": creation_id,
            "name": h["path"],
            "verifiedUsing": [
                {
                    "type": "Hash",
                    "algorithm": "sha256",
                    "hashValue": h["sha256"],
                }
            ],
        })
    graph.append({
        "type": "software_SpdxDocument",
        "spdxId": doc_id,
        "creationInfo": creation_id,
        "name": "nexus-polycc-sbom",
        "rootElement": [pkg_id],
    })
    graph.append({
        "type": "Relationship",
        "spdxId": f"{doc_id}#rel-contains",
        "creationInfo": creation_id,
        "relationshipType": "contains",
        "from": pkg_id,
        "to": file_ids,
    })
    return {
        "@context": "https://spdx.org/rdf/3.0.0/spdx-json-ld.json",
        "@graph": graph,
    }


def validate_spdx_30(doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if doc.get("@context") != "https://spdx.org/rdf/3.0.0/spdx-json-ld.json":
        errs.append("invalid SPDX 3.0 @context")
    graph = doc.get("@graph")
    if not isinstance(graph, list) or not graph:
        errs.append("@graph must be a non-empty list")
        return errs
    types = {item.get("type") for item in graph if isinstance(item, dict)}
    for req in ("CreationInfo", "software_Package", "software_File", "software_SpdxDocument", "Relationship"):
        if req not in types:
            errs.append(f"SPDX 3.0 @graph missing required element type {req!r}")
    for idx, item in enumerate(graph):
        if item.get("type") == "software_File":
            vu = item.get("verifiedUsing", [])
            if not vu or vu[0].get("algorithm") != "sha256" or not _is_sha256_hex(vu[0].get("hashValue")):
                errs.append(f"SPDX file element[{idx}] missing valid sha256 verifiedUsing digest")
        if "name" in item:
            errs.extend(_check_brand_clean_value(item["name"], f"spdx.graph[{idx}].name"))
    return errs


def generate_slsa_v1_provenance(
    *,
    subject_name: str,
    subject_sha256: str,
    profile_id: str,
    repo_root: Path = REPO_ROOT,
    input_files: tuple[str, ...] = DEFAULT_INPUT_FILES,
    builder_id: str = "https://github.com/Shatoshinakamoto/nexus-polycc/builders/local-verifier",
    timestamp: str = _DEFAULT_TIMESTAMP,
) -> dict[str, Any]:
    if not _is_sha256_hex(subject_sha256):
        raise ValueError("subject_sha256 must be a 64-character lowercase/hex SHA-256 digest")
    errs_brand = _check_brand_clean_value(subject_name, "subject_name") + _check_brand_clean_value(builder_id, "builder_id")
    if errs_brand:
        raise ValueError("; ".join(errs_brand))

    all_profiles = load_all_profiles()["profiles"]
    by_id = {p["id"]: p for p in all_profiles}
    prof = by_id.get(profile_id)
    if prof is None:
        raise ValueError(f"unknown profile_id: {profile_id!r}")
    if prof.get("experimental") or prof.get("dev_check_only") or "production" not in prof.get("roles", []):
        raise ValueError(f"experimental dev-check-only profile {profile_id!r} cannot receive release SLSA provenance")

    hashed = _hash_files(repo_root, input_files)
    inv_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"slsa:{subject_name}:{subject_sha256}:{profile_id}"))
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256.lower()}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://nexus-polycc.invalid/build/production-profile/v1",
                "externalParameters": {
                    "profile_id": profile_id,
                    "family": prof.get("family", ""),
                    "attestation_tier": "unsigned_local_statement_v1",
                },
                "resolvedDependencies": [
                    {"uri": f"file://{h['path']}", "digest": {"sha256": h["sha256"]}}
                    for h in hashed
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id, "version": {"nexus-polycc": "0.1.0"}},
                "metadata": {
                    "invocationId": inv_id,
                    "startedOn": timestamp,
                    "finishedOn": timestamp,
                },
            },
        },
    }


def validate_slsa_v1_provenance(stmt: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    if stmt.get("_type") != "https://in-toto.io/Statement/v1":
        errs.append("_type must be 'https://in-toto.io/Statement/v1'")
    if stmt.get("predicateType") != "https://slsa.dev/provenance/v1":
        errs.append("predicateType must be 'https://slsa.dev/provenance/v1'")
    subjects = stmt.get("subject", [])
    if not isinstance(subjects, list) or not subjects:
        errs.append("subject must be a non-empty list")
    else:
        for idx, sub in enumerate(subjects):
            if not _is_sha256_hex(sub.get("digest", {}).get("sha256")):
                errs.append(f"subject[{idx}] missing valid sha256 digest")
            errs.extend(_check_brand_clean_value(sub.get("name", ""), f"slsa.subject[{idx}].name"))
    pred = stmt.get("predicate", {})
    bdef = pred.get("buildDefinition", {}) if isinstance(pred, dict) else {}
    rdet = pred.get("runDetails", {}) if isinstance(pred, dict) else {}
    bid = rdet.get("builder", {}).get("id", "") if isinstance(rdet.get("builder"), dict) else ""
    if not bid:
        errs.append("runDetails.builder.id missing")
    errs.extend(_check_brand_clean_value(bid, "slsa.runDetails.builder.id"))
    deps = bdef.get("resolvedDependencies", [])
    if not isinstance(deps, list) or not deps:
        errs.append("buildDefinition.resolvedDependencies must be non-empty")
    return errs


def build_and_verify_bundle(
    *,
    profile_id: str = "clang-production",
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    brand_violations = scan_profiles()
    cdx = generate_cyclonedx_15(repo_root=repo_root)
    spdx = generate_spdx_30(repo_root=repo_root)
    subject_sha = hashlib.sha256(json.dumps(cdx, sort_keys=True).encode("utf-8")).hexdigest()
    slsa = generate_slsa_v1_provenance(
        subject_name="nexus-polycc-profiles-manifest.cdx.json",
        subject_sha256=subject_sha,
        profile_id=profile_id,
        repo_root=repo_root,
    )
    cdx_errs = validate_cyclonedx_15(cdx)
    spdx_errs = validate_spdx_30(spdx)
    slsa_errs = validate_slsa_v1_provenance(slsa)
    ok = not (brand_violations or cdx_errs or spdx_errs or slsa_errs)
    return {
        "ok": ok,
        "schema": "nexus-polycc.supply-chain-bundle.v1",
        "capability_contract": CAPABILITY_CONTRACT,
        "attestation_tier": "unsigned_local_statement_v1",
        "brand_leak_violations": brand_violations,
        "cyclonedx_errors": cdx_errs,
        "spdx_errors": spdx_errs,
        "slsa_errors": slsa_errs,
        "cyclonedx_15": cdx,
        "spdx_30": spdx,
        "slsa_v1": slsa,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PCC-ENT-15 SBOM & SLSA v1.0 provenance generator")
    ap.add_argument("--profile-id", default="clang-production")
    ap.add_argument("--out-dir", type=Path, default=None)
    args = ap.parse_args(argv)
    bundle = build_and_verify_bundle(profile_id=args.profile_id)
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "bom.cdx.json").write_text(json.dumps(bundle["cyclonedx_15"], indent=2), encoding="utf-8")
        (args.out_dir / "bom.spdx3.json").write_text(json.dumps(bundle["spdx_30"], indent=2), encoding="utf-8")
        (args.out_dir / "provenance.slsa-v1.json").write_text(json.dumps(bundle["slsa_v1"], indent=2), encoding="utf-8")
    summary = {k: v for k, v in bundle.items() if k not in ("cyclonedx_15", "spdx_30", "slsa_v1")}
    print(json.dumps(summary, indent=2))
    return 0 if bundle["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
