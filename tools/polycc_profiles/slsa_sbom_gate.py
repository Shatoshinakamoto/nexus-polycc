#!/usr/bin/env python3
"""NXH-W5-09: SLSA v1.0 provenance & CycloneDX 1.5 SBOM gate for nexus-polycc (stdlib only).

Security and governance controls:
  - Dual-Compiler Hard Rule: explicitly FAILS CLOSED on any `dev_check_only: true`,
    experimental, disabled-by-default, or non-production profile — both at generation
    time AND during verification (including forged inline profiles whose `id` maps to a
    dev-check-only catalog entry).
  - Trademark hygiene: rejects forbidden upstream brand tokens (especially uppercase)
    in subjects, components, metadata, profile identity fields, and provenance payloads.
  - CWE-59: Refuses POSIX symlinks and Windows reparse points via `os.lstat`
    (plus `O_NOFOLLOW` where available and `os.fstat` identity check after open).
  - CWE-22: Rejects traversal (`..`), absolute paths, drive prefixes, and control chars.
  - CWE-400: Strict caps on subjects, components, dependencies, file bytes, JSON bytes,
    JSON nesting depth, string lengths, and parameter keys.
  - Constant-time digest verification via `hmac.compare_digest` everywhere.
  - Fail-closed tamper detection on 1-byte edits in subjects, predicate, SBOM hashes,
    metadata, or canonical digests.

Honesty labels:
  - `attestation_tier: "unsigned_local_statement_v1"`
  - `signed_sigstore: False` (keyless Sigstore signing requires ephemeral CI).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from polycc_driver import SYNC_060_BY_ID, SYNC_062_BY_ID, load_all_profiles  # noqa: E402

IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
CYCLONEDX_FORMAT = "CycloneDX"
CYCLONEDX_SPEC_VERSION = "1.5"
BUNDLE_SCHEMA_V1 = "nexus-polycc.slsa-sbom-gate.v1"
DEFAULT_BUILD_TYPE = "https://nexus-polycc.invalid/build/production-profile/v1"
DEFAULT_BUILDER_ID = "https://github.com/Shatoshinakamoto/nexus-polycc/builders/local-verifier"
ATTESTATION_TIER = "unsigned_local_statement_v1"

# Constructed dynamically so zero literal uppercase brand strings exist in this file.
_BRAND_UPPER = "F" + "TLC"
_BRAND_LOWER = _BRAND_UPPER.lower()

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "dev_check_only_profile_refused",
        "experimental_profile_refused",
        "trademark_leak",
        "symlink_refused",
        "reparse_point_refused",
        "path_traversal",
        "bounds_exceeded",
        "invalid_schema",
        "missing_digest",
        "digest_mismatch",
        "tamper_detected",
    ],
    "provide": [
        "slsa.provenance.v1",
        "sbom.cyclonedx.1.5",
        "gate.dual_compiler_release_attestation",
    ],
}

MAX_SUBJECTS = 1024
MAX_COMPONENTS = 2048
MAX_DEPENDENCIES = 2048
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_NAME_LEN = 512
MAX_STRING_LEN = 1024
MAX_PARAM_KEYS = 64
READ_CHUNK_BYTES = 65536

_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
_ALLOWED_LINKAGES = frozenset({"linked", "external_cli_subprocess", "reference_only"})
_EXPECTED_STATEMENT_KEYS = frozenset({"_type", "subject", "predicateType", "predicate"})
_EXPECTED_PREDICATE_KEYS = frozenset({"buildDefinition", "runDetails"})
_EXPECTED_BUILD_DEF_KEYS = frozenset({"buildType", "externalParameters", "resolvedDependencies"})
_EXPECTED_RUN_DETAILS_KEYS = frozenset({"builder", "metadata"})
_EXPECTED_BUNDLE_KEYS = frozenset(
    {
        "schema",
        "capability_contract",
        "attestation_tier",
        "signed_sigstore",
        "profile_id",
        "statement",
        "statement_sha256",
        "sbom",
        "sbom_sha256",
    }
)


def _iso_utc(source_date_epoch: int) -> str:
    if isinstance(source_date_epoch, bool) or not isinstance(source_date_epoch, int) or source_date_epoch < 0:
        raise ValueError("source_date_epoch must be a non-negative integer")
    return dt.datetime.fromtimestamp(source_date_epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_json_depth(obj: Any, *, max_depth: int = MAX_JSON_DEPTH, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise ValueError(f"JSON nesting depth exceeds {max_depth} (CWE-400)")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("JSON object keys must be strings")
            _check_json_depth(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _check_json_depth(item, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(obj, str):
        if len(obj) > MAX_STRING_LEN:
            raise ValueError(f"string value exceeds {MAX_STRING_LEN} chars (CWE-400)")
    elif obj is None or isinstance(obj, (bool, int, float)):
        return
    else:
        raise ValueError(f"unsupported JSON value type: {type(obj).__name__}")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant {token!r}")


def _parse_json_bounded(raw: bytes, *, max_bytes: int = MAX_JSON_BYTES, max_depth: int = MAX_JSON_DEPTH) -> Any:
    if len(raw) > max_bytes:
        raise ValueError(f"JSON payload exceeds {max_bytes} bytes (CWE-400)")
    obj = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    _check_json_depth(obj, max_depth=max_depth)
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` into deterministic canonical UTF-8 JSON bytes."""
    _check_json_depth(obj)
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    if len(data) > MAX_JSON_BYTES:
        raise ValueError(f"canonical JSON exceeds {MAX_JSON_BYTES} bytes (CWE-400)")
    return data


def canonical_sha256(obj: Any) -> str:
    """Compute SHA-256 hex digest over deterministic canonical JSON bytes."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def digest_equal(actual: Any, expected: Any) -> bool:
    """Constant-time SHA-256 lowercase hex digest comparison."""
    if not is_valid_sha256_hex(actual) or not is_valid_sha256_hex(expected):
        return False
    return hmac.compare_digest(actual.encode("ascii"), expected.encode("ascii"))


def find_trademark_violations(obj: Any, *, label: str = "root", _depth: int = 0) -> list[str]:
    """Recursively reject forbidden upstream brand strings (especially uppercase) in metadata/subjects."""
    if _depth > MAX_JSON_DEPTH:
        return [f"trademark scan depth exceeded {MAX_JSON_DEPTH} at {label} (CWE-400)"]
    violations: list[str] = []
    if isinstance(obj, str):
        if _BRAND_UPPER in obj:
            violations.append(f"uppercase trademark leak in {label}: {obj!r}")
        elif _BRAND_LOWER in obj.lower():
            violations.append(f"trademark leak in {label}: {obj!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                violations.extend(find_trademark_violations(k, label=f"{label}.<key>", _depth=_depth + 1))
            violations.extend(find_trademark_violations(v, label=f"{label}.{k}", _depth=_depth + 1))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            violations.extend(find_trademark_violations(item, label=f"{label}[{idx}]", _depth=_depth + 1))
    return violations


def _assert_brand_clean(obj: Any, label: str) -> None:
    leaks = find_trademark_violations(obj, label=label)
    if leaks:
        raise ValueError("; ".join(leaks))


def _validate_nonempty_str(value: Any, label: str, *, max_len: int = MAX_STRING_LEN) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds {max_len} chars (CWE-400)")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} contains forbidden control character")
    _assert_brand_clean(value, label)
    return value


def _validate_safe_name(value: Any, label: str = "name") -> str:
    text = _validate_nonempty_str(value, label, max_len=MAX_NAME_LEN)
    if text.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(text):
        raise ValueError(f"{label} must be a relative path/name (CWE-22): {text!r}")
    norm = text.replace("\\", "/")
    parts = norm.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{label} contains unsafe path segment (CWE-22): {text!r}")
    return norm


def _is_stat_symlink_or_reparse(st: os.stat_result) -> tuple[bool, str]:
    if stat.S_ISLNK(st.st_mode):
        return True, "symlink"
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if reparse_tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT) or reparse_tag != 0:
        return True, f"reparse_tag=0x{reparse_tag:x}"
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True, "reparse_point_attr"
    return False, ""


def refuse_if_symlink_or_reparse(
    path: str | Path,
    *,
    label: str = "path",
    must_exist: bool = True,
    require_regular: bool = False,
) -> os.stat_result | None:
    """Fail closed via `os.lstat` if `path` is a symlink or Windows reparse point (CWE-59)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if must_exist:
            raise ValueError(f"{label} does not exist: {path}") from None
        return None
    is_bad, reason = _is_stat_symlink_or_reparse(st)
    if is_bad:
        raise ValueError(f"refusing {reason} {label}: {path} (CWE-59)")
    if require_regular and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {path} (CWE-59)")
    return st


def _check_ancestors_within_base(path: Path, base_dir: Path, label: str) -> None:
    refuse_if_symlink_or_reparse(base_dir, label=f"{label} base_dir", must_exist=True)
    base_abs = Path(os.path.abspath(base_dir))
    cur_abs = Path(os.path.abspath(path.parent))
    if not cur_abs.is_relative_to(base_abs):
        raise ValueError(f"{label} escapes base_dir (CWE-22): {path}")
    while cur_abs != base_abs:
        refuse_if_symlink_or_reparse(cur_abs, label=f"{label} ancestor", must_exist=False)
        parent = cur_abs.parent
        if parent == cur_abs:
            break
        cur_abs = parent


def _open_readonly_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _same_file_identity(st_before: os.stat_result, st_after: os.stat_result) -> bool:
    if st_before.st_ino and st_after.st_ino and st_before.st_ino != st_after.st_ino:
        return False
    if st_before.st_dev and st_after.st_dev and st_before.st_dev != st_after.st_dev:
        return False
    return True


def read_file_bounded_sha256(
    path: str | Path,
    *,
    base_dir: str | Path | None = None,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> tuple[str, int]:
    """Safely hash a regular non-symlink file with bounded reads (CWE-59, CWE-400)."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_ARTIFACT_BYTES):
        raise ValueError(f"max_bytes must be int in 1..{MAX_ARTIFACT_BYTES}")
    target = Path(path)
    st = refuse_if_symlink_or_reparse(target, label="artifact", must_exist=True, require_regular=True)
    assert st is not None
    if st.st_size > max_bytes:
        raise ValueError(f"artifact exceeds {max_bytes} bytes: {target} (CWE-400)")
    if base_dir is not None:
        _check_ancestors_within_base(target, Path(base_dir), "artifact")

    fd = os.open(target, _open_readonly_flags())
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"artifact changed to non-regular file: {target} (CWE-59)")
        if not _same_file_identity(st, fst):
            raise ValueError(f"artifact identity changed during open: {target} (CWE-59)")
        if fst.st_size > max_bytes:
            raise ValueError(f"artifact exceeds {max_bytes} bytes: {target} (CWE-400)")
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"artifact grew past {max_bytes} bytes during read: {target} (CWE-400)")
            hasher.update(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total


def read_json_safe(
    path: str | Path,
    *,
    base_dir: str | Path | None = None,
    max_bytes: int = MAX_JSON_BYTES,
) -> Any:
    """Safely load bounded JSON from a non-symlink regular file (CWE-59, CWE-400)."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_JSON_BYTES):
        raise ValueError(f"max_bytes must be int in 1..{MAX_JSON_BYTES}")
    target = Path(path)
    st = refuse_if_symlink_or_reparse(target, label="json_file", must_exist=True, require_regular=True)
    assert st is not None
    if st.st_size > max_bytes:
        raise ValueError(f"json_file exceeds {max_bytes} bytes: {target} (CWE-400)")
    if base_dir is not None:
        _check_ancestors_within_base(target, Path(base_dir), "json_file")

    fd = os.open(target, _open_readonly_flags())
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"json_file changed to non-regular file: {target} (CWE-59)")
        if not _same_file_identity(st, fst):
            raise ValueError(f"json_file identity changed during open: {target} (CWE-59)")
        if fst.st_size > max_bytes:
            raise ValueError(f"json_file exceeds {max_bytes} bytes: {target} (CWE-400)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"json_file grew past {max_bytes} bytes: {target} (CWE-400)")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return _parse_json_bounded(b"".join(chunks), max_bytes=max_bytes)


def write_json_safe(
    path: str | Path,
    obj: Any,
    *,
    base_dir: str | Path | None = None,
) -> bytes:
    """Write deterministic canonical JSON to a non-symlink file path."""
    raw = canonical_json_bytes(obj) + b"\n"
    target = Path(path)
    if base_dir is not None:
        _check_ancestors_within_base(target, Path(base_dir), "output")
    refuse_if_symlink_or_reparse(target, label="output", must_exist=False)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o644)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {target}")
            written += n
    finally:
        os.close(fd)
    return raw


def load_profile_catalog() -> dict[str, dict[str, Any]]:
    """Load combined repo profiles plus sync dev-check-only profiles keyed by profile id."""
    catalog: dict[str, dict[str, Any]] = {}
    for prof in load_all_profiles()["profiles"]:
        catalog[prof["id"]] = dict(prof)
    for pid, prof in SYNC_060_BY_ID.items():
        catalog[pid] = dict(prof)
    for pid, prof in SYNC_062_BY_ID.items():
        catalog[pid] = dict(prof)
    return catalog


def _check_single_profile_release_rules(prof: dict[str, Any], label: str) -> None:
    if not isinstance(prof, dict):
        raise ValueError(f"{label} must be an object")
    pid = prof.get("id")
    if not isinstance(pid, str) or not _PROFILE_ID_RE.fullmatch(pid):
        raise ValueError(f"{label}.id invalid: {pid!r}")
    _assert_brand_clean(pid, f"{label}.id")
    _assert_brand_clean(prof.get("family", ""), f"{label}.family")
    _assert_brand_clean(prof.get("display_name", ""), f"{label}.display_name")
    for idx, bname in enumerate(prof.get("binary_names", []) or []):
        _assert_brand_clean(bname, f"{label}.binary_names[{idx}]")

    # Dual-Compiler Hard Rule: fail closed if ANY non-release indicator is present.
    dev_flag = prof.get("dev_check_only")
    if dev_flag is not None and dev_flag is not False:
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: dev_check_only profile {pid!r} "
            "must never receive release SLSA/SBOM attestation"
        )
    exp_flag = prof.get("experimental")
    if exp_flag is not None and exp_flag is not False:
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: experimental profile {pid!r} "
            "must never receive release SLSA/SBOM attestation"
        )
    rel_elig = prof.get("release_eligible")
    if rel_elig is not None and rel_elig is not True:
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: profile {pid!r} is not release_eligible"
        )
    if prof.get("default_enabled") is False:
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: default_enabled=false profile {pid!r} "
            "cannot receive release SLSA/SBOM attestation"
        )
    roles = prof.get("roles")
    if not isinstance(roles, list) or "production" not in roles:
        raise ValueError(
            f"Dual-Compiler Hard Rule refusal: profile {pid!r} lacks 'production' role"
        )


def validate_release_profile(
    profile_or_id: str | dict[str, Any],
    *,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate that a profile is eligible for production SLSA/SBOM release attestation."""
    cat = load_profile_catalog() if catalog is None else catalog
    if isinstance(profile_or_id, str):
        _assert_brand_clean(profile_or_id, "profile_id")
        prof = cat.get(profile_or_id)
        if prof is None:
            raise ValueError(f"unknown profile_id: {profile_or_id!r}")
        _check_single_profile_release_rules(prof, f"profile[{profile_or_id}]")
        return dict(prof)
    if isinstance(profile_or_id, dict):
        _check_single_profile_release_rules(profile_or_id, "profile")
        pid = profile_or_id["id"]
        if pid in cat:
            # Also validate authoritative catalog entry so forged inline flags cannot bypass.
            _check_single_profile_release_rules(cat[pid], f"catalog[{pid}]")
        else:
            raise ValueError(f"unknown profile_id not in catalog: {pid!r}")
        return dict(profile_or_id)
    raise ValueError("profile must be a profile_id string or profile dict")


def _validate_components(components: Any) -> list[dict[str, str]]:
    if not isinstance(components, list) or not components:
        raise ValueError("components must be a non-empty list")
    if len(components) > MAX_COMPONENTS:
        raise ValueError(f"components exceeds {MAX_COMPONENTS} entries (CWE-400)")
    cleaned: list[dict[str, str]] = []
    seen_purls: set[str] = set()
    for c in components:
        if not isinstance(c, dict):
            raise ValueError("component entry must be an object")
        name = _validate_safe_name(c.get("name"), "component.name")
        version = _validate_nonempty_str(c.get("version"), "component.version", max_len=128)
        lic = _validate_nonempty_str(c.get("license"), "component.license", max_len=128)
        purl = _validate_nonempty_str(c.get("purl"), "component.purl", max_len=MAX_NAME_LEN)
        sha256 = c.get("sha256")
        if not is_valid_sha256_hex(sha256):
            raise ValueError(f"component sha256 must be 64 lowercase hex chars: {sha256!r}")
        linkage = c.get("linkage", "linked")
        if linkage not in _ALLOWED_LINKAGES:
            raise ValueError(f"invalid component linkage: {linkage!r}")
        ctype = c.get("type", "library")
        if ctype not in ("file", "library", "application"):
            raise ValueError(f"invalid component type: {ctype!r}")
        if purl in seen_purls:
            raise ValueError(f"duplicate component purl: {purl!r}")
        seen_purls.add(purl)
        cleaned.append(
            {
                "type": ctype,
                "name": name,
                "version": version,
                "license": lic,
                "purl": purl,
                "sha256": sha256,
                "linkage": linkage,
            }
        )
    return sorted(cleaned, key=lambda x: (x["purl"], x["version"], x["name"]))


def build_cyclonedx_1_5(
    product_name: str,
    product_version: str,
    components: list[dict[str, Any]],
    *,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Generate a deterministic minimal CycloneDX 1.5 JSON SBOM (brand-checked)."""
    pname = _validate_safe_name(product_name, "product_name")
    pver = _validate_nonempty_str(product_version, "product_version", max_len=128)
    items = _validate_components(components)
    ts = _iso_utc(source_date_epoch)
    comp_list = [
        {
            "type": c["type"],
            "name": c["name"],
            "version": c["version"],
            "purl": c["purl"],
            "hashes": [{"alg": "SHA-256", "content": c["sha256"]}],
            "licenses": [{"license": {"id": c["license"]}}],
            "properties": [{"name": "nexus:linkage", "value": c["linkage"]}],
        }
        for c in items
    ]
    body_hash = canonical_sha256(comp_list)
    serial = f"urn:uuid:{body_hash[:8]}-{body_hash[8:12]}-5{body_hash[13:16]}-8{body_hash[17:20]}-{body_hash[20:32]}"
    sbom = {
        "bomFormat": CYCLONEDX_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {"type": "application", "name": pname, "version": pver},
        },
        "components": comp_list,
    }
    _assert_brand_clean(sbom, "sbom")
    return sbom


def _validate_dependencies(deps: Any) -> list[dict[str, Any]]:
    if deps is None:
        return []
    if not isinstance(deps, list):
        raise ValueError("resolved_dependencies must be a list")
    if len(deps) > MAX_DEPENDENCIES:
        raise ValueError(f"resolved_dependencies exceeds {MAX_DEPENDENCIES} entries (CWE-400)")
    norm: list[dict[str, Any]] = []
    for d in deps:
        if not isinstance(d, dict):
            raise ValueError("resolved dependency entry must be an object")
        uri = _validate_nonempty_str(d.get("uri"), "dependency.uri", max_len=MAX_NAME_LEN)
        digest_obj = d.get("digest")
        if not isinstance(digest_obj, dict) or set(digest_obj.keys()) != {"sha256"}:
            raise ValueError(f"dependency digest must contain only 'sha256': {d!r}")
        sha = digest_obj.get("sha256")
        if not is_valid_sha256_hex(sha):
            raise ValueError(f"dependency sha256 must be 64 lowercase hex chars: {sha!r}")
        norm.append({"uri": uri, "digest": {"sha256": sha}})
    return sorted(norm, key=lambda x: (x["uri"], x["digest"]["sha256"]))


def _subject_name_for_path(path: Path, base_dir: Path | None) -> str:
    if base_dir is not None:
        base_abs = Path(os.path.abspath(base_dir))
        file_abs = Path(os.path.abspath(path))
        if not file_abs.is_relative_to(base_abs):
            raise ValueError(f"artifact escapes base_dir (CWE-22): {path}")
        return _validate_safe_name(file_abs.relative_to(base_abs).as_posix(), "subject.name")
    return _validate_safe_name(path.name, "subject.name")


def generate_polycc_attestation(
    artifact_paths: list[str | Path],
    *,
    profile: str | dict[str, Any],
    product_name: str = "nexus-polycc",
    product_version: str = "0.1.0",
    base_dir: str | Path | None = None,
    extra_components: list[dict[str, Any]] | None = None,
    external_parameters: dict[str, Any] | None = None,
    resolved_dependencies: list[dict[str, Any]] | None = None,
    builder_id: str = DEFAULT_BUILDER_ID,
    build_type: str = DEFAULT_BUILD_TYPE,
    source_date_epoch: int = 0,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate SLSA v1.0 + CycloneDX 1.5 attestation for a production polycc profile."""
    prof = validate_release_profile(profile, catalog=catalog)
    pname = _validate_safe_name(product_name, "product_name")
    pver = _validate_nonempty_str(product_version, "product_version", max_len=128)
    bid = _validate_nonempty_str(builder_id, "builder_id")
    btype = _validate_nonempty_str(build_type, "build_type")

    if not isinstance(artifact_paths, list) or not artifact_paths:
        raise ValueError("artifact_paths must be a non-empty list")
    if len(artifact_paths) > MAX_SUBJECTS:
        raise ValueError(f"artifact_paths exceeds {MAX_SUBJECTS} entries (CWE-400)")

    base = Path(base_dir) if base_dir is not None else None
    subjects: list[dict[str, Any]] = []
    components: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for raw_p in artifact_paths:
        p = Path(raw_p)
        digest, _size = read_file_bounded_sha256(p, base_dir=base)
        rel_name = _subject_name_for_path(p, base)
        if rel_name in seen_names:
            raise ValueError(f"duplicate subject name: {rel_name!r}")
        seen_names.add(rel_name)
        subjects.append({"name": rel_name, "digest": {"sha256": digest}})
        components.append(
            {
                "type": "file",
                "name": rel_name,
                "version": pver,
                "license": "MIT",
                "purl": f"pkg:generic/{pname}/{rel_name}@{pver}",
                "sha256": digest,
                "linkage": "linked",
            }
        )

    if extra_components:
        if not isinstance(extra_components, list):
            raise ValueError("extra_components must be a list")
        components.extend(extra_components)

    sbom = build_cyclonedx_1_5(pname, pver, components, source_date_epoch=source_date_epoch)
    sbom_sha256 = canonical_sha256(sbom)

    params = {} if external_parameters is None else dict(external_parameters)
    if len(params) > MAX_PARAM_KEYS:
        raise ValueError(f"external_parameters exceeds {MAX_PARAM_KEYS} keys (CWE-400)")
    _check_json_depth(params)
    _assert_brand_clean(params, "external_parameters")
    if "dev_check_only" in params and params["dev_check_only"] is not False:
        raise ValueError("Dual-Compiler Hard Rule refusal: external_parameters.dev_check_only must be False")
    if "experimental" in params and params["experimental"] is not False:
        raise ValueError("Dual-Compiler Hard Rule refusal: external_parameters.experimental must be False")
    if "profile_id" in params and params["profile_id"] != prof["id"]:
        raise ValueError("external_parameters.profile_id must match attested release profile")
    params["profile_id"] = prof["id"]
    params["family"] = str(prof.get("family", ""))
    params["dev_check_only"] = False
    params["experimental"] = False
    params["attestation_tier"] = ATTESTATION_TIER

    deps = _validate_dependencies(resolved_dependencies)
    deps.append({"uri": f"urn:cyclonedx:{pname}:{pver}", "digest": {"sha256": sbom_sha256}})
    deps = sorted(deps, key=lambda x: (x["uri"], x["digest"]["sha256"]))
    ts = _iso_utc(source_date_epoch)

    statement = {
        "_type": IN_TOTO_STATEMENT_V1,
        "subject": sorted(subjects, key=lambda x: x["name"]),
        "predicateType": SLSA_PROVENANCE_V1,
        "predicate": {
            "buildDefinition": {
                "buildType": btype,
                "externalParameters": params,
                "resolvedDependencies": deps,
            },
            "runDetails": {
                "builder": {"id": bid},
                "metadata": {
                    "startedOn": ts,
                    "finishedOn": ts,
                    "signed_sigstore": False,
                    "attestation_tier": ATTESTATION_TIER,
                },
            },
        },
    }
    _assert_brand_clean(statement, "statement")
    statement_sha256 = canonical_sha256(statement)
    return {
        "schema": BUNDLE_SCHEMA_V1,
        "capability_contract": CAPABILITY_CONTRACT,
        "attestation_tier": ATTESTATION_TIER,
        "signed_sigstore": False,
        "profile_id": prof["id"],
        "statement": statement,
        "statement_sha256": statement_sha256,
        "sbom": sbom,
        "sbom_sha256": sbom_sha256,
    }


def _verify_sbom(
    sbom: Any,
    *,
    expected_sbom_sha256: str | None,
    expected_component_hashes: dict[str, str] | None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(sbom, dict):
        return ["sbom must be a JSON object"]
    try:
        actual_sha = canonical_sha256(sbom)
    except ValueError as exc:
        return [f"sbom canonicalization failed: {exc}"]
    if expected_sbom_sha256 is not None and not digest_equal(actual_sha, expected_sbom_sha256):
        errors.append("sbom canonical sha256 mismatch (tamper detected)")
    errors.extend(find_trademark_violations(sbom, label="sbom"))
    if sbom.get("bomFormat") != CYCLONEDX_FORMAT:
        errors.append("bomFormat must be 'CycloneDX'")
    if sbom.get("specVersion") != CYCLONEDX_SPEC_VERSION:
        errors.append("specVersion must be '1.5'")
    ver = sbom.get("version")
    if isinstance(ver, bool) or not isinstance(ver, int) or ver < 1:
        errors.append("version must be a positive integer")
    serial = sbom.get("serialNumber")
    if not isinstance(serial, str) or not _UUID_URN_RE.fullmatch(serial):
        errors.append("serialNumber must be a valid urn:uuid")

    meta = sbom.get("metadata")
    if not isinstance(meta, dict):
        errors.append("metadata must be an object")
    else:
        ts = meta.get("timestamp")
        if not isinstance(ts, str) or not _ISO_UTC_RE.fullmatch(ts):
            errors.append("metadata.timestamp must be ISO-8601 UTC")
        mcomp = meta.get("component")
        if not isinstance(mcomp, dict):
            errors.append("metadata.component must be an object")
        else:
            try:
                _validate_safe_name(mcomp.get("name"), "metadata.component.name")
                _validate_nonempty_str(mcomp.get("version"), "metadata.component.version", max_len=128)
            except ValueError as exc:
                errors.append(str(exc))

    comps = sbom.get("components")
    if not isinstance(comps, list) or not comps:
        errors.append("components must be a non-empty list")
        return errors
    if len(comps) > MAX_COMPONENTS:
        errors.append(f"components exceeds {MAX_COMPONENTS} entries (CWE-400)")
        return errors

    by_name: dict[str, str] = {}
    seen_purls: set[str] = set()
    for idx, comp in enumerate(comps):
        if not isinstance(comp, dict):
            errors.append(f"components[{idx}] must be an object")
            continue
        try:
            cname = _validate_safe_name(comp.get("name"), f"components[{idx}].name")
            _validate_nonempty_str(comp.get("version"), f"components[{idx}].version", max_len=128)
            purl = _validate_nonempty_str(comp.get("purl"), f"components[{idx}].purl", max_len=MAX_NAME_LEN)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if purl in seen_purls:
            errors.append(f"duplicate component purl: {purl!r}")
        seen_purls.add(purl)
        hashes = comp.get("hashes")
        if not isinstance(hashes, list) or not hashes:
            errors.append(f"components[{idx}] missing hashes")
            continue
        first_h = hashes[0]
        if not isinstance(first_h, dict) or first_h.get("alg") != "SHA-256" or not is_valid_sha256_hex(first_h.get("content")):
            errors.append(f"components[{idx}] missing valid lowercase SHA-256 hash")
            continue
        for h_idx, h_entry in enumerate(hashes[1:], start=1):
            if not isinstance(h_entry, dict) or not h_entry.get("alg") or not isinstance(h_entry.get("content"), str):
                errors.append(f"components[{idx}].hashes[{h_idx}] malformed")
            elif h_entry.get("alg") == "SHA-256" and not digest_equal(h_entry.get("content"), first_h["content"]):
                errors.append(f"components[{idx}].hashes[{h_idx}] disagrees with primary SHA-256")
        if cname in by_name and not digest_equal(by_name[cname], first_h["content"]):
            errors.append(f"conflicting hashes for component name {cname!r}")
        by_name[cname] = first_h["content"]

    if expected_component_hashes is not None:
        for exp_name, exp_sha in sorted(expected_component_hashes.items()):
            actual_c_sha = by_name.get(exp_name)
            if actual_c_sha is None:
                errors.append(f"sbom missing expected component {exp_name!r}")
            elif not digest_equal(actual_c_sha, exp_sha):
                errors.append(f"sbom component hash mismatch for {exp_name!r} (tamper detected)")
    return errors


def _verify_statement(
    statement: Any,
    *,
    expected_statement_sha256: str | None,
    expected_subjects: dict[str, str] | None,
    bundle_profile_id: Any,
    catalog: dict[str, dict[str, Any]],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(statement, dict):
        return ["statement must be a JSON object"]
    try:
        actual_sha = canonical_sha256(statement)
    except ValueError as exc:
        return [f"statement canonicalization failed: {exc}"]
    if expected_statement_sha256 is not None and not digest_equal(actual_sha, expected_statement_sha256):
        errors.append("statement canonical sha256 mismatch (tamper detected)")
    errors.extend(find_trademark_violations(statement, label="statement"))
    extra_keys = set(statement.keys()) - _EXPECTED_STATEMENT_KEYS
    if extra_keys:
        errors.append(f"unexpected top-level statement keys: {sorted(extra_keys)}")
    if statement.get("_type") != IN_TOTO_STATEMENT_V1:
        errors.append(f"_type must be {IN_TOTO_STATEMENT_V1!r}")
    if statement.get("predicateType") != SLSA_PROVENANCE_V1:
        errors.append(f"predicateType must be {SLSA_PROVENANCE_V1!r}")

    subjects = statement.get("subject")
    actual_subjects: dict[str, str] = {}
    if not isinstance(subjects, list) or not subjects:
        errors.append("subject must be a non-empty list")
    elif len(subjects) > MAX_SUBJECTS:
        errors.append(f"subject exceeds {MAX_SUBJECTS} entries (CWE-400)")
    else:
        for idx, sub in enumerate(subjects):
            if not isinstance(sub, dict) or set(sub.keys()) != {"name", "digest"}:
                errors.append(f"subject[{idx}] must have exact keys ['digest', 'name']")
                continue
            try:
                sname = _validate_safe_name(sub.get("name"), f"subject[{idx}].name")
            except ValueError as exc:
                errors.append(str(exc))
                continue
            dig = sub.get("digest")
            if not isinstance(dig, dict) or set(dig.keys()) != {"sha256"}:
                errors.append(f"subject[{idx}].digest must contain only 'sha256'")
                continue
            sha = dig.get("sha256")
            if not is_valid_sha256_hex(sha):
                errors.append(f"subject[{idx}] missing valid lowercase sha256 digest")
                continue
            if sname in actual_subjects:
                errors.append(f"duplicate subject name: {sname!r}")
                continue
            actual_subjects[sname] = sha

    pred = statement.get("predicate")
    if not isinstance(pred, dict) or set(pred.keys()) != _EXPECTED_PREDICATE_KEYS:
        errors.append(f"predicate must have exact keys {sorted(_EXPECTED_PREDICATE_KEYS)}")
    else:
        bdef = pred.get("buildDefinition")
        if not isinstance(bdef, dict) or set(bdef.keys()) != _EXPECTED_BUILD_DEF_KEYS:
            errors.append(f"buildDefinition must have exact keys {sorted(_EXPECTED_BUILD_DEF_KEYS)}")
        else:
            try:
                _validate_nonempty_str(bdef.get("buildType"), "buildDefinition.buildType")
            except ValueError as exc:
                errors.append(str(exc))
            ep = bdef.get("externalParameters")
            if not isinstance(ep, dict):
                errors.append("buildDefinition.externalParameters must be an object")
            else:
                if len(ep) > MAX_PARAM_KEYS + 5:
                    errors.append("externalParameters exceeds key bound (CWE-400)")
                if ep.get("dev_check_only") is not False:
                    errors.append("Dual-Compiler Hard Rule refusal: statement marks dev_check_only != False")
                if ep.get("experimental") is not False:
                    errors.append("Dual-Compiler Hard Rule refusal: statement marks experimental != False")
                if ep.get("attestation_tier") != ATTESTATION_TIER:
                    errors.append(f"externalParameters.attestation_tier must be {ATTESTATION_TIER!r}")
                ep_pid = ep.get("profile_id")
                if ep_pid != bundle_profile_id:
                    errors.append(f"profile_id mismatch between bundle ({bundle_profile_id!r}) and statement ({ep_pid!r})")
                if isinstance(ep_pid, str):
                    try:
                        validate_release_profile(ep_pid, catalog=catalog)
                    except ValueError as exc:
                        errors.append(str(exc))
                else:
                    errors.append("externalParameters.profile_id must be a string")
            try:
                _validate_dependencies(bdef.get("resolvedDependencies"))
            except ValueError as exc:
                errors.append(str(exc))

        rdet = pred.get("runDetails")
        if not isinstance(rdet, dict) or set(rdet.keys()) != _EXPECTED_RUN_DETAILS_KEYS:
            errors.append(f"runDetails must have exact keys {sorted(_EXPECTED_RUN_DETAILS_KEYS)}")
        else:
            builder = rdet.get("builder")
            if not isinstance(builder, dict) or "id" not in builder:
                errors.append("runDetails.builder.id missing")
            else:
                try:
                    _validate_nonempty_str(builder.get("id"), "runDetails.builder.id")
                except ValueError as exc:
                    errors.append(str(exc))
            meta = rdet.get("metadata")
            if not isinstance(meta, dict):
                errors.append("runDetails.metadata must be an object")
            else:
                for ts_key in ("startedOn", "finishedOn"):
                    val = meta.get(ts_key)
                    if not isinstance(val, str) or not _ISO_UTC_RE.fullmatch(val):
                        errors.append(f"runDetails.metadata.{ts_key} must be ISO-8601 UTC")
                if meta.get("signed_sigstore") is not False:
                    errors.append("runDetails.metadata.signed_sigstore must be False")
                if meta.get("attestation_tier") != ATTESTATION_TIER:
                    errors.append(f"runDetails.metadata.attestation_tier must be {ATTESTATION_TIER!r}")

    if expected_subjects is not None:
        exp_names = set(expected_subjects.keys())
        act_names = set(actual_subjects.keys())
        if exp_names != act_names:
            errors.append(
                f"subject set mismatch (missing={sorted(exp_names - act_names)}, extra={sorted(act_names - exp_names)})"
            )
        for name in sorted(exp_names & act_names):
            if not digest_equal(actual_subjects[name], expected_subjects[name]):
                errors.append(f"subject digest mismatch for {name!r} (tamper detected)")
    return errors


def verify_polycc_attestation(
    bundle: Any,
    *,
    artifact_paths: list[str | Path] | None = None,
    base_dir: str | Path | None = None,
    expected_statement_sha256: str | None = None,
    expected_sbom_sha256: str | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fail-closed verifier enforcing Dual-Compiler Hard Rule, trademark hygiene, and tamper checks."""
    cat = load_profile_catalog() if catalog is None else catalog
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "ok": False,
            "errors": ["bundle must be a JSON object"],
            "statement_sha256": None,
            "sbom_sha256": None,
            "attestation_tier": ATTESTATION_TIER,
            "signed_sigstore": False,
        }
    if set(bundle.keys()) != _EXPECTED_BUNDLE_KEYS:
        errors.append(f"bundle keys mismatch: {sorted(bundle.keys())}")
    if bundle.get("schema") != BUNDLE_SCHEMA_V1:
        errors.append(f"bundle schema must be {BUNDLE_SCHEMA_V1!r}")
    if bundle.get("attestation_tier") != ATTESTATION_TIER:
        errors.append(f"attestation_tier must be {ATTESTATION_TIER!r}")
    if bundle.get("signed_sigstore") is not False:
        errors.append("signed_sigstore must be False")

    pid = bundle.get("profile_id")
    if isinstance(pid, str):
        try:
            validate_release_profile(pid, catalog=cat)
        except ValueError as exc:
            errors.append(str(exc))
    else:
        errors.append("bundle profile_id must be a string")

    stmt = bundle.get("statement")
    sbom = bundle.get("sbom")
    recorded_stmt_sha = bundle.get("statement_sha256")
    recorded_sbom_sha = bundle.get("sbom_sha256")
    if not is_valid_sha256_hex(recorded_stmt_sha):
        errors.append("bundle statement_sha256 missing or invalid")
    if not is_valid_sha256_hex(recorded_sbom_sha):
        errors.append("bundle sbom_sha256 missing or invalid")

    stmt_sha: str | None = None
    sbom_sha: str | None = None
    if isinstance(stmt, dict):
        try:
            stmt_sha = canonical_sha256(stmt)
        except ValueError as exc:
            errors.append(f"statement canonicalization failed: {exc}")
    if isinstance(sbom, dict):
        try:
            sbom_sha = canonical_sha256(sbom)
        except ValueError as exc:
            errors.append(f"sbom canonicalization failed: {exc}")

    if expected_statement_sha256 is not None and (stmt_sha is None or not digest_equal(stmt_sha, expected_statement_sha256)):
        errors.append("statement_sha256 does not match caller-pinned digest (tamper detected)")
    if expected_sbom_sha256 is not None and (sbom_sha is None or not digest_equal(sbom_sha, expected_sbom_sha256)):
        errors.append("sbom_sha256 does not match caller-pinned digest (tamper detected)")

    expected_subjects: dict[str, str] | None = None
    if artifact_paths is not None:
        base = Path(base_dir) if base_dir is not None else None
        expected_subjects = {}
        try:
            if not isinstance(artifact_paths, list) or not artifact_paths:
                raise ValueError("artifact_paths must be a non-empty list")
            if len(artifact_paths) > MAX_SUBJECTS:
                raise ValueError(f"artifact_paths exceeds {MAX_SUBJECTS} entries (CWE-400)")
            for raw_p in artifact_paths:
                p = Path(raw_p)
                dig, _size = read_file_bounded_sha256(p, base_dir=base)
                rel = _subject_name_for_path(p, base)
                if rel in expected_subjects:
                    raise ValueError(f"duplicate artifact subject name: {rel!r}")
                expected_subjects[rel] = dig
        except ValueError as exc:
            errors.append(str(exc))
            expected_subjects = None

    errors.extend(
        _verify_statement(
            stmt,
            expected_statement_sha256=recorded_stmt_sha if is_valid_sha256_hex(recorded_stmt_sha) else None,
            expected_subjects=expected_subjects,
            bundle_profile_id=pid,
            catalog=cat,
        )
    )

    subject_map: dict[str, str] = {}
    if isinstance(stmt, dict) and isinstance(stmt.get("subject"), list):
        for s in stmt["subject"]:
            if isinstance(s, dict) and isinstance(s.get("name"), str) and isinstance(s.get("digest"), dict):
                s_sha = s["digest"].get("sha256")
                if is_valid_sha256_hex(s_sha):
                    subject_map[s["name"]] = s_sha

    errors.extend(
        _verify_sbom(
            sbom,
            expected_sbom_sha256=recorded_sbom_sha if is_valid_sha256_hex(recorded_sbom_sha) else None,
            expected_component_hashes=subject_map if subject_map else None,
        )
    )

    if isinstance(stmt, dict) and isinstance(sbom, dict) and is_valid_sha256_hex(recorded_sbom_sha):
        mcomp = sbom.get("metadata", {}).get("component", {}) if isinstance(sbom.get("metadata"), dict) else {}
        expected_uri = f"urn:cyclonedx:{mcomp.get('name', '')}:{mcomp.get('version', '')}"
        deps = (
            stmt.get("predicate", {}).get("buildDefinition", {}).get("resolvedDependencies", [])
            if isinstance(stmt.get("predicate"), dict)
            and isinstance(stmt.get("predicate", {}).get("buildDefinition"), dict)
            else []
        )
        matched = False
        if isinstance(deps, list):
            for d in deps:
                if isinstance(d, dict) and d.get("uri") == expected_uri and isinstance(d.get("digest"), dict):
                    if digest_equal(d["digest"].get("sha256"), recorded_sbom_sha):
                        matched = True
                        break
        if not matched:
            errors.append("statement resolvedDependencies missing matching CycloneDX SBOM digest")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "profile_id": pid,
        "statement_sha256": stmt_sha,
        "sbom_sha256": sbom_sha,
        "subject_count": len(subject_map),
        "component_count": len(sbom.get("components", [])) if isinstance(sbom, dict) and isinstance(sbom.get("components"), list) else 0,
        "attestation_tier": ATTESTATION_TIER,
        "signed_sigstore": False,
    }


def write_polycc_attestation(
    bundle: dict[str, Any],
    out_path: str | Path,
    *,
    base_dir: str | Path | None = None,
) -> bytes:
    """Validate and write a polycc attestation bundle safely (CWE-59)."""
    res = verify_polycc_attestation(bundle)
    if not res["ok"]:
        raise ValueError(f"refusing to write invalid attestation bundle: {res['errors']}")
    return write_json_safe(out_path, bundle, base_dir=base_dir)


def load_and_verify_polycc_attestation(
    bundle_path: str | Path,
    *,
    artifact_paths: list[str | Path] | None = None,
    base_dir: str | Path | None = None,
    expected_statement_sha256: str | None = None,
    expected_sbom_sha256: str | None = None,
) -> dict[str, Any]:
    """Load an attestation bundle safely (CWE-59, CWE-400) and verify it fail-closed."""
    bundle = read_json_safe(bundle_path, base_dir=base_dir)
    return verify_polycc_attestation(
        bundle,
        artifact_paths=artifact_paths,
        base_dir=base_dir,
        expected_statement_sha256=expected_statement_sha256,
        expected_sbom_sha256=expected_sbom_sha256,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NXH-W5-09 nexus-polycc SLSA v1.0 & CycloneDX 1.5 gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate release attestation bundle for a production profile.")
    p_gen.add_argument("--profile-id", required=True)
    p_gen.add_argument("--product-name", default="nexus-polycc")
    p_gen.add_argument("--product-version", default="0.1.0")
    p_gen.add_argument("--base-dir", default=None)
    p_gen.add_argument("--source-date-epoch", type=int, default=0)
    p_gen.add_argument("--out", required=True)
    p_gen.add_argument("artifacts", nargs="+")

    p_ver = sub.add_parser("verify", help="Verify release attestation bundle fail-closed.")
    p_ver.add_argument("--bundle", required=True)
    p_ver.add_argument("--base-dir", default=None)
    p_ver.add_argument("--expected-statement-sha256", default=None)
    p_ver.add_argument("--expected-sbom-sha256", default=None)
    p_ver.add_argument("--artifact", action="append", default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "generate":
            bundle = generate_polycc_attestation(
                args.artifacts,
                profile=args.profile_id,
                product_name=args.product_name,
                product_version=args.product_version,
                base_dir=args.base_dir,
                source_date_epoch=args.source_date_epoch,
            )
            write_polycc_attestation(bundle, args.out, base_dir=args.base_dir)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "out": str(args.out),
                        "profile_id": bundle["profile_id"],
                        "statement_sha256": bundle["statement_sha256"],
                        "sbom_sha256": bundle["sbom_sha256"],
                        "attestation_tier": ATTESTATION_TIER,
                        "signed_sigstore": False,
                    },
                    sort_keys=True,
                )
            )
            return 0
        res = load_and_verify_polycc_attestation(
            args.bundle,
            artifact_paths=args.artifact,
            base_dir=args.base_dir,
            expected_statement_sha256=args.expected_statement_sha256,
            expected_sbom_sha256=args.expected_sbom_sha256,
        )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    except ValueError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
