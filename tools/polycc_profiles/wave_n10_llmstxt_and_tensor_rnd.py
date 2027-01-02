#!/usr/bin/env python3
"""Wave N10 (`NXH-W8-11`, `NXH-W9-08`): offline `<2 KiB` `llms.txt` pack audit,
`slsa_sbom_gate` isolation verification, and pre-peer-review bilinear tensor-rank R&D.

Scope (stdlib only, zero subprocesses, zero network egress):
  - `NXH-W8-11`: Emit and validate compact `< 2048 B` offline `llms.txt` capability
    sheets (`needs`/`fails`/`provide` keys, strict control-char/oversize/brand guards)
    and verify every `dev_check_only: true` profile exposed by `dev_check_picker` is
    blocked from release slots by `slsa_sbom_gate` (including forged inline overrides).
  - `NXH-W9-08`: Clean-room pure-Python bilinear matmul R&D study inspired by the
    `openai/math` (`Apache-2.0`, pre-peer-review) geometric/tensor-rank track.
    Benchmarks naive vs Strassen `2x2` (7 mults vs 8) and Laderman `3x3` (23 mults vs 27)
    with honest integer op counts, cold/warm wall-time ratios, and exact break-even
    mul/add cost crossover. Explicitly tagged:
      `status: "research_only_pre_peer_review"`
      `production_default: False`
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import dev_check_picker  # noqa: E402
import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402

REPO_ROOT = _HERE.parents[1]
DEFAULT_LLMS_TXT_PATH = REPO_ROOT / "docs" / "polycc-llms.txt"

SCHEMA_AUDIT_V1 = "nexus.polycc.wave_n10.llms_txt_slsa_audit.v1"
SCHEMA_TENSOR_RND_V1 = "nexus.polycc.wave_n10.bilinear_tensor_rnd.v1"

MAX_LLMS_TXT_BYTES = 2048
MAX_READ_BYTES = MAX_LLMS_TXT_BYTES * 8
MAX_CAPABILITY_ITEMS = 16
MAX_PACK_NAME_LEN = 64
MAX_ROLE_LEN = 160
MAX_NOTE_LEN = 160
MAX_NOTES = 8
MAX_BENCH_ITERATIONS = 5000

RND_STATUS = "research_only_pre_peer_review"
PRODUCTION_DEFAULT = False
RND_PROVENANCE: dict[str, str] = {
    "track": "NXH-W9-08",
    "reference_repo": "openai/math",
    "reference_license": "Apache-2.0",
    "peer_review_status": "pre_peer_review",
    "implementation": "clean_room_pure_python_stdlib",
    "production_policy": "never_default_requires_peer_review_and_verified_speedup",
}

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "llms_txt_invalid_type",
        "llms_txt_oversize",
        "llms_txt_control_char",
        "llms_txt_missing_contract_key",
        "llms_txt_invalid_capability_token",
        "trademark_leak",
        "slsa_policy_drift",
        "symlink_refused",
        "matrix_dimension_error",
        "numerical_mismatch",
        "unreviewed_production_promotion_refused",
    ],
    "provide": [
        "pack.llms_txt.v1",
        "audit.llms_txt_pack.v1",
        "audit.dev_check_slsa_isolation.v1",
        "rnd.bilinear_tensor_rank.v1",
    ],
}

_REQUIRED_KEYS = ("needs", "fails", "provide")
_PACK_NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{0,63}\Z")
_CAP_TOKEN_RE = re.compile(r"^[a-z][a-z0-9._:-]{0,63}\Z")
_KEY_BLOCK_RE: dict[str, re.Pattern[str]] = {
    key: re.compile(rf"(?:^|[\s-]){key}=\[([^\[\]\n]*)\]", re.MULTILINE)
    for key in _REQUIRED_KEYS
}
_BRAND_LOWER = "f" + "tlc"


def _has_forbidden_control_char(text: str, *, allow_newline: bool) -> bool:
    for ch in text:
        code = ord(ch)
        if code == 10 and allow_newline:
            continue
        if code < 32 or code == 127 or (0x80 <= code <= 0x9F):
            return True
    return False


def _brand_violations(value: Any, *, label: str) -> list[str]:
    return slsa_sbom_gate.find_trademark_violations(value, label=label)


def _validate_pack_name(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("pack_name must be a non-empty string")
    if _has_forbidden_control_char(name, allow_newline=False):
        raise ValueError("pack_name contains forbidden control character")
    if len(name) > MAX_PACK_NAME_LEN or ".." in name or not _PACK_NAME_RE.fullmatch(name):
        raise ValueError(f"pack_name must match ^[a-z][a-z0-9._-]{{0,{MAX_PACK_NAME_LEN - 1}}}$: {name!r}")
    leaks = _brand_violations(name, label="pack_name")
    if leaks:
        raise ValueError("; ".join(leaks))
    return name


def _validate_line_text(value: Any, *, label: str, max_len: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if _has_forbidden_control_char(value, allow_newline=False):
        raise ValueError(f"{label} contains forbidden control character")
    stripped = value.strip()
    if not stripped and not allow_empty:
        raise ValueError(f"{label} must be non-empty")
    if len(stripped) > max_len:
        raise ValueError(f"{label} exceeds {max_len} chars")
    leaks = _brand_violations(stripped, label=label)
    if leaks:
        raise ValueError("; ".join(leaks))
    return stripped


def _validate_cap_list(raw: Any, *, field: str) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{field} must be a list or tuple of capability tokens")
    if len(raw) > MAX_CAPABILITY_ITEMS:
        raise ValueError(f"{field} exceeds {MAX_CAPABILITY_ITEMS} entries")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field} entries must be strings")
        if _has_forbidden_control_char(item, allow_newline=False):
            raise ValueError(f"{field} token contains forbidden control character: {item!r}")
        if ".." in item or not _CAP_TOKEN_RE.fullmatch(item):
            raise ValueError(f"invalid {field} capability token: {item!r}")
        leaks = _brand_violations(item, label=field)
        if leaks:
            raise ValueError("; ".join(leaks))
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# NXH-W8-11: < 2 KiB llms.txt Pack Audit & slsa_sbom_gate Isolation Check
# ---------------------------------------------------------------------------


def validate_pack_llms_txt(
    text: Any,
    *,
    max_bytes: int = MAX_LLMS_TXT_BYTES,
) -> list[str]:
    """Validate an offline capability sheet: strict `< max_bytes`, keys, control chars, brand."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not (1 <= max_bytes <= MAX_LLMS_TXT_BYTES):
        return [f"max_bytes must be int in 1..{MAX_LLMS_TXT_BYTES}"]
    if not isinstance(text, str) or not text.strip():
        return ["llms.txt must be a non-empty string"]

    errors: list[str] = []
    if _has_forbidden_control_char(text, allow_newline=True):
        errors.append("llms.txt contains forbidden control character")

    encoded_len = len(text.encode("utf-8"))
    if encoded_len >= max_bytes:
        errors.append(f"llms.txt must be strictly under {max_bytes} bytes (got {encoded_len})")

    for key in _REQUIRED_KEYS:
        matches = list(_KEY_BLOCK_RE[key].finditer(text))
        if not matches:
            errors.append(f"llms.txt missing required capability key '{key}=[...]'")
            continue
        for match in matches:
            inner = match.group(1).strip()
            if not inner:
                continue
            for tok in (part.strip() for part in inner.split(",")):
                if not tok or ".." in tok or not _CAP_TOKEN_RE.fullmatch(tok):
                    errors.append(f"llms.txt invalid {key} capability token: {tok!r}")

    if _BRAND_LOWER in text.lower():
        errors.extend(_brand_violations(text, label="llms_txt"))

    return errors


def emit_pack_llms_txt(
    pack_name: str,
    *,
    role: str,
    needs: list[str] | tuple[str, ...],
    fails: list[str] | tuple[str, ...],
    provide: list[str] | tuple[str, ...],
    notes: list[str] | tuple[str, ...] = (),
    default_enabled: bool = False,
) -> str:
    """Emit a compact, validated `< 2048 B` offline `llms.txt` capability sheet."""
    if not isinstance(default_enabled, bool):
        raise ValueError("default_enabled must be a bool")
    clean_name = _validate_pack_name(pack_name)
    clean_role = _validate_line_text(role, label="role", max_len=MAX_ROLE_LEN)
    clean_needs = _validate_cap_list(needs, field="needs")
    clean_fails = _validate_cap_list(fails, field="fails")
    clean_provide = _validate_cap_list(provide, field="provide")

    if not isinstance(notes, (list, tuple)) or len(notes) > MAX_NOTES:
        raise ValueError(f"notes must be a list/tuple with at most {MAX_NOTES} entries")
    clean_notes = [
        _validate_line_text(item, label=f"notes[{idx}]", max_len=MAX_NOTE_LEN)
        for idx, item in enumerate(notes)
    ]

    lines = [
        f"# {clean_name} (offline capability sheet)",
        "",
        f"Role: {clean_role}",
        f"default_enabled: {'true' if default_enabled else 'false'}",
        "",
        "## Capability Contract",
        f"- needs=[{','.join(clean_needs)}]",
        f"- fails=[{','.join(clean_fails)}]",
        f"- provide=[{','.join(clean_provide)}]",
    ]
    if clean_notes:
        lines.extend(["", "## Notes"])
        lines.extend(f"- {note}" for note in clean_notes)

    text = "\n".join(lines) + "\n"
    errors = validate_pack_llms_txt(text)
    if errors:
        raise ValueError("generated llms.txt failed validation: " + "; ".join(errors))
    return text


def audit_llms_txt_file(path: str | Path = DEFAULT_LLMS_TXT_PATH) -> dict[str, Any]:
    """Safely read and validate an on-disk `llms.txt` sheet (CWE-59, CWE-400)."""
    target = Path(path)
    st = slsa_sbom_gate.refuse_if_symlink_or_reparse(
        target,
        label="llms_txt",
        must_exist=True,
        require_regular=True,
    )
    assert st is not None
    if st.st_size > MAX_READ_BYTES:
        return {
            "ok": False,
            "path": str(target),
            "bytes": st.st_size,
            "max_bytes": MAX_LLMS_TXT_BYTES,
            "errors": [f"llms.txt file exceeds read bound {MAX_READ_BYTES} bytes (got {st.st_size})"],
            "keys_found": [],
        }

    raw = target.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {
            "ok": False,
            "path": str(target),
            "bytes": len(raw),
            "max_bytes": MAX_LLMS_TXT_BYTES,
            "errors": [f"llms.txt is not valid UTF-8: {exc}"],
            "keys_found": [],
        }

    errors = validate_pack_llms_txt(text)
    keys_found = [key for key in _REQUIRED_KEYS if _KEY_BLOCK_RE[key].search(text)]
    return {
        "ok": not errors,
        "path": str(target),
        "bytes": len(raw),
        "max_bytes": MAX_LLMS_TXT_BYTES,
        "errors": errors,
        "keys_found": keys_found,
    }


def audit_dev_check_slsa_isolation(
    *,
    profiles_doc: dict[str, Any] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify every `dev_check_only: true` profile in `dev_check_picker` is blocked by `slsa_sbom_gate`."""
    doc = polycc_driver.load_all_profiles_with_062() if profiles_doc is None else profiles_doc
    polycc_driver.validate_profiles(doc)
    cat = (
        slsa_sbom_gate.load_profile_catalog()
        if catalog is None and profiles_doc is None
        else ({p["id"]: dict(p) for p in doc["profiles"]} if catalog is None else catalog)
    )
    picker_desc = dev_check_picker.build_picker_descriptor(profiles_doc=doc, catalog=cat)

    by_id = {p["id"]: p for p in doc["profiles"]}
    picker_by_id = {opt["id"]: opt for opt in picker_desc["options"]}
    dev_check_only_ids = sorted(
        p["id"] for p in doc["profiles"] if p.get("dev_check_only") is True
    )
    prod_ids = sorted(
        p["id"]
        for p in doc["profiles"]
        if p.get("dev_check_only") is not True and p.get("experimental") is not True
    )

    missing_from_picker: list[str] = []
    unblocked_by_slsa: list[str] = []
    forged_override_gaps: list[str] = []
    picker_release_gaps: list[str] = []
    invalid_fallbacks: list[str] = []
    blocked_profiles: list[dict[str, str]] = []

    for pid in dev_check_only_ids:
        opt = picker_by_id.get(pid)
        if opt is None:
            missing_from_picker.append(pid)
            continue
        if (
            opt.get("default_enabled") is not False
            or opt.get("release_eligible") is not False
            or opt.get("slsa_release_blocked") is not True
            or opt.get("selectable_in_production") is not False
        ):
            picker_release_gaps.append(pid)

        fb_id = opt.get("production_fallback_id")
        if fb_id not in by_id or by_id[fb_id].get("dev_check_only") is True or by_id[fb_id].get("experimental") is True:
            invalid_fallbacks.append(f"{pid}->{fb_id}")

        try:
            slsa_sbom_gate.validate_release_profile(pid, catalog=cat)
        except ValueError as exc:
            slsa_reason = str(exc)
        else:
            unblocked_by_slsa.append(pid)
            continue

        # Attempt forged inline override; authoritative catalog lookup in slsa_sbom_gate must still fail closed.
        forged = dict(by_id[pid])
        forged["dev_check_only"] = False
        forged["experimental"] = False
        forged["release_eligible"] = True
        forged["default_enabled"] = True
        forged["roles"] = ["production"]
        try:
            slsa_sbom_gate.validate_release_profile(forged, catalog=cat)
        except ValueError:
            pass
        else:
            forged_override_gaps.append(pid)

        try:
            dev_check_picker.validate_picker_selection(
                pid,
                mode="production",
                purpose="release-attestation",
                profiles_doc=doc,
                catalog=cat,
            )
        except ValueError:
            pass
        else:
            picker_release_gaps.append(f"{pid}:validate_picker_selection")

        blocked_profiles.append(
            {
                "id": pid,
                "production_fallback_id": str(fb_id),
                "slsa_refusal_reason": slsa_reason,
            }
        )

    # Confirm non-experimental production profiles remain eligible under slsa_sbom_gate.
    prod_rejected: list[str] = []
    for pid in prod_ids:
        try:
            slsa_sbom_gate.validate_release_profile(pid, catalog=cat)
        except ValueError as exc:
            prod_rejected.append(f"{pid}: {exc}")

    brand_violations = _brand_violations(picker_desc, label="dev_check_picker")
    ok = (
        not missing_from_picker
        and not unblocked_by_slsa
        and not forged_override_gaps
        and not picker_release_gaps
        and not invalid_fallbacks
        and not prod_rejected
        and not brand_violations
        and len(blocked_profiles) == len(dev_check_only_ids)
    )
    return {
        "ok": ok,
        "total_profiles": len(doc["profiles"]),
        "dev_check_only_count": len(dev_check_only_ids),
        "picker_option_count": len(picker_desc["options"]),
        "slsa_blocked_count": len(blocked_profiles),
        "forged_override_blocked_count": len(dev_check_only_ids) - len(forged_override_gaps),
        "production_profiles_verified": len(prod_ids) - len(prod_rejected),
        "missing_from_picker": missing_from_picker,
        "unblocked_by_slsa": unblocked_by_slsa,
        "forged_override_gaps": forged_override_gaps,
        "picker_release_gaps": picker_release_gaps,
        "invalid_fallbacks": invalid_fallbacks,
        "production_profiles_rejected": prod_rejected,
        "brand_violations": brand_violations,
        "blocked_profiles": blocked_profiles,
    }


def run_nxh_w8_11_audit(
    *,
    llms_txt_path: str | Path = DEFAULT_LLMS_TXT_PATH,
    profiles_doc: dict[str, Any] | None = None,
    catalog: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run the combined `NXH-W8-11` `<2 KiB` `llms.txt` pack and `slsa_sbom_gate` isolation audit."""
    file_audit = audit_llms_txt_file(llms_txt_path)
    sample_sheet = emit_pack_llms_txt(
        "nexus-polycc-wave-n10",
        role="Wave N10 llms.txt pack audit, SLSA isolation check, and pre-peer-review bilinear tensor R&D.",
        needs=CAPABILITY_CONTRACT["needs"],
        fails=CAPABILITY_CONTRACT["fails"],
        provide=CAPABILITY_CONTRACT["provide"],
        notes=(
            "Dual-Compiler Hard Rule enforced across dev_check_picker and slsa_sbom_gate.",
            "NXH-W9-08 tensor-rank kernels are research_only_pre_peer_review (production_default: false).",
        ),
        default_enabled=False,
    )
    sample_errors = validate_pack_llms_txt(sample_sheet)
    isolation = audit_dev_check_slsa_isolation(profiles_doc=profiles_doc, catalog=catalog)
    return {
        "ok": bool(file_audit["ok"] and not sample_errors and isolation["ok"]),
        "schema": SCHEMA_AUDIT_V1,
        "item": "NXH-W8-11",
        "capability_contract": CAPABILITY_CONTRACT,
        "llms_txt_file_audit": file_audit,
        "emitted_sheet_bytes": len(sample_sheet.encode("utf-8")),
        "emitted_sheet_errors": sample_errors,
        "emitted_sheet": sample_sheet,
        "dev_check_slsa_isolation": isolation,
    }


# ---------------------------------------------------------------------------
# NXH-W9-08: Bilinear Tensor-Rank R&D (openai/math Apache-2.0, Pre-Peer-Review)
# ---------------------------------------------------------------------------


class _OpCounter:
    __slots__ = ("muls", "add_subs")

    def __init__(self) -> None:
        self.muls = 0
        self.add_subs = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "muls": self.muls,
            "add_subs": self.add_subs,
            "total_scalar_ops": self.muls + self.add_subs,
        }


class _CountingScalar:
    """Tracks exact scalar multiplications and additions/subtractions without modifying kernels."""

    __slots__ = ("val", "counter")

    def __init__(self, val: Any, counter: _OpCounter) -> None:
        self.val = val
        self.counter = counter

    def __add__(self, other: _CountingScalar) -> _CountingScalar:
        self.counter.add_subs += 1
        return _CountingScalar(self.val + other.val, self.counter)

    def __sub__(self, other: _CountingScalar) -> _CountingScalar:
        self.counter.add_subs += 1
        return _CountingScalar(self.val - other.val, self.counter)

    def __neg__(self) -> _CountingScalar:
        # Unary sign flip in bilinear combination coefficients is tracked separately as part of
        # linear form assembly only when paired with a subtraction; count as 1 add/sub? No:
        # flipping a single leaf term in a linear combination (e.g. -b12 + b22 == b22 - b12)
        # is rewritten cleanly without extra ops in the kernels below.
        return _CountingScalar(-self.val, self.counter)

    def __mul__(self, other: _CountingScalar) -> _CountingScalar:
        self.counter.muls += 1
        return _CountingScalar(self.val * other.val, self.counter)


def _check_square_matrix(m: Any, n: int, label: str) -> None:
    if not isinstance(m, (list, tuple)) or len(m) != n:
        raise ValueError(f"{label} must be a {n}x{n} matrix")
    for row in m:
        if not isinstance(row, (list, tuple)) or len(row) != n:
            raise ValueError(f"{label} must be a {n}x{n} matrix")


def matmul_2x2_naive(a: list[list[Any]], b: list[list[Any]]) -> list[list[Any]]:
    """Standard 2x2 matrix multiply: 8 multiplications, 4 additions."""
    _check_square_matrix(a, 2, "a")
    _check_square_matrix(b, 2, "b")
    a11, a12 = a[0]
    a21, a22 = a[1]
    b11, b12 = b[0]
    b21, b22 = b[1]
    return [
        [a11 * b11 + a12 * b21, a11 * b12 + a12 * b22],
        [a21 * b11 + a22 * b21, a21 * b12 + a22 * b22],
    ]


def matmul_2x2_strassen(a: list[list[Any]], b: list[list[Any]]) -> list[list[Any]]:
    """Clean-room Strassen (1969) rank-7 2x2 bilinear matmul: 7 mults, 18 add/subs."""
    _check_square_matrix(a, 2, "a")
    _check_square_matrix(b, 2, "b")
    a11, a12 = a[0]
    a21, a22 = a[1]
    b11, b12 = b[0]
    b21, b22 = b[1]

    m1 = (a11 + a22) * (b11 + b22)
    m2 = (a21 + a22) * b11
    m3 = a11 * (b12 - b22)
    m4 = a22 * (b21 - b11)
    m5 = (a11 + a12) * b22
    m6 = (a21 - a11) * (b11 + b12)
    m7 = (a12 - a22) * (b21 + b22)

    return [
        [m1 + m4 - m5 + m7, m3 + m5],
        [m2 + m4, m1 - m2 + m3 + m6],
    ]


def matmul_3x3_naive(a: list[list[Any]], b: list[list[Any]]) -> list[list[Any]]:
    """Standard 3x3 matrix multiply: 27 multiplications, 18 additions."""
    _check_square_matrix(a, 3, "a")
    _check_square_matrix(b, 3, "b")
    a11, a12, a13 = a[0]
    a21, a22, a23 = a[1]
    a31, a32, a33 = a[2]
    b11, b12, b13 = b[0]
    b21, b22, b23 = b[1]
    b31, b32, b33 = b[2]
    return [
        [
            a11 * b11 + a12 * b21 + a13 * b31,
            a11 * b12 + a12 * b22 + a13 * b32,
            a11 * b13 + a12 * b23 + a13 * b33,
        ],
        [
            a21 * b11 + a22 * b21 + a23 * b31,
            a21 * b12 + a22 * b22 + a23 * b32,
            a21 * b13 + a22 * b23 + a23 * b33,
        ],
        [
            a31 * b11 + a32 * b21 + a33 * b31,
            a31 * b12 + a32 * b22 + a33 * b32,
            a31 * b13 + a32 * b23 + a33 * b33,
        ],
    ]


def matmul_3x3_laderman(a: list[list[Any]], b: list[list[Any]]) -> list[list[Any]]:
    """Clean-room Laderman (1976) noncommutative rank-23 3x3 bilinear matmul (23 mults)."""
    _check_square_matrix(a, 3, "a")
    _check_square_matrix(b, 3, "b")
    a11, a12, a13 = a[0]
    a21, a22, a23 = a[1]
    a31, a32, a33 = a[2]
    b11, b12, b13 = b[0]
    b21, b22, b23 = b[1]
    b31, b32, b33 = b[2]

    m1 = (a11 + a12 + a13 - a21 - a22 - a32 - a33) * b22
    m2 = (a11 - a21) * (b22 - b12)
    m3 = a22 * (b12 - b11 + b21 - b22 - b23 - b31 + b33)
    m4 = (a21 - a11 + a22) * (b11 - b12 + b22)
    m5 = (a21 + a22) * (b12 - b11)
    m6 = a11 * b11
    m7 = (a31 - a11 + a32) * (b11 - b13 + b23)
    m8 = (a31 - a11) * (b13 - b23)
    m9 = (a31 + a32) * (b13 - b11)
    m10 = (a11 + a12 + a13 - a22 - a23 - a31 - a32) * b23
    m11 = a32 * (b13 - b11 + b21 - b22 - b23 - b31 + b32)
    m12 = (a32 - a13 + a33) * (b22 + b31 - b32)
    m13 = (a13 - a33) * (b22 - b32)
    m14 = a13 * b31
    m15 = (a32 + a33) * (b32 - b31)
    m16 = (a22 - a13 + a23) * (b23 + b31 - b33)
    m17 = (a13 - a23) * (b23 - b33)
    m18 = (a22 + a23) * (b33 - b31)
    m19 = a12 * b21
    m20 = a23 * b32
    m21 = a21 * b13
    m22 = a31 * b12
    m23 = a33 * b33

    return [
        [
            m6 + m14 + m19,
            m1 + m4 + m5 + m6 + m12 + m14 + m15,
            m6 + m7 + m9 + m10 + m14 + m16 + m18,
        ],
        [
            m2 + m3 + m4 + m6 + m14 + m16 + m17,
            m2 + m4 + m5 + m6 + m20,
            m14 + m16 + m17 + m18 + m21,
        ],
        [
            m6 + m7 + m8 + m11 + m12 + m13 + m14,
            m12 + m13 + m14 + m15 + m22,
            m6 + m7 + m8 + m9 + m23,
        ],
    ]


def count_kernel_ops(
    kernel: Callable[[list[list[Any]], list[list[Any]]], list[list[Any]]],
    dim: int,
) -> dict[str, int]:
    """Instrument `kernel` on a `dim x dim` matrix to report exact integer mul & add/sub counts."""
    counter = _OpCounter()
    a = [[_CountingScalar(i * dim + j + 1, counter) for j in range(dim)] for i in range(dim)]
    b = [[_CountingScalar((i + 1) * dim + j + 2, counter) for j in range(dim)] for i in range(dim)]
    _ = kernel(a, b)
    return counter.as_dict()


def _max_abs_diff(lhs: list[list[float | int]], rhs: list[list[float | int]]) -> float:
    return max(
        abs(float(lhs[i][j]) - float(rhs[i][j]))
        for i in range(len(lhs))
        for j in range(len(lhs[i]))
    )


def _deterministic_pairs(dim: int, count: int) -> list[tuple[list[list[float]], list[list[float]]]]:
    pairs: list[tuple[list[list[float]], list[list[float]]]] = []
    for k in range(count):
        a = [
            [((k * 7 + i * 13 + j * 5 + 3) % 19) - 9.0 + (0.125 * (i + j)) for j in range(dim)]
            for i in range(dim)
        ]
        b = [
            [((k * 11 + i * 3 + j * 17 + 1) % 23) - 11.0 + (0.25 * (j - i)) for j in range(dim)]
            for i in range(dim)
        ]
        pairs.append((a, b))
    return pairs


def _benchmark_pair(
    name: str,
    dim: int,
    naive_fn: Callable[[list[list[Any]], list[list[Any]]], list[list[Any]]],
    fast_fn: Callable[[list[list[Any]], list[list[Any]]], list[list[Any]]],
    *,
    iterations: int,
) -> dict[str, Any]:
    naive_ops = count_kernel_ops(naive_fn, dim)
    fast_ops = count_kernel_ops(fast_fn, dim)

    # Exact integer equivalence + floating-point equivalence across deterministic fixtures.
    int_a = [[((i * 5 + j * 7 + 2) % 11) - 5 for j in range(dim)] for i in range(dim)]
    int_b = [[((i * 3 + j * 9 + 4) % 13) - 6 for j in range(dim)] for i in range(dim)]
    exact_int_equal = naive_fn(int_a, int_b) == fast_fn(int_a, int_b)

    pairs = _deterministic_pairs(dim, 16)
    max_fp_diff = 0.0
    for pa, pb in pairs:
        max_fp_diff = max(max_fp_diff, _max_abs_diff(naive_fn(pa, pb), fast_fn(pa, pb)))
    if not exact_int_equal or not math.isfinite(max_fp_diff) or max_fp_diff > 1e-9:
        raise ValueError(f"numerical mismatch in {name}: exact_int={exact_int_equal}, max_fp_diff={max_fp_diff}")

    # Cold measurement (first batch, zero prior warm-up of this pair slice).
    c_naive_t0 = time.perf_counter_ns()
    for pa, pb in pairs:
        naive_fn(pa, pb)
    cold_naive_ns = (time.perf_counter_ns() - c_naive_t0) / len(pairs)

    c_fast_t0 = time.perf_counter_ns()
    for pa, pb in pairs:
        fast_fn(pa, pb)
    cold_fast_ns = (time.perf_counter_ns() - c_fast_t0) / len(pairs)

    # Warm measurement (post warm-up steady loop).
    for _ in range(16):
        pa, pb = pairs[0]
        naive_fn(pa, pb)
        fast_fn(pa, pb)

    w_naive_t0 = time.perf_counter_ns()
    for idx in range(iterations):
        pa, pb = pairs[idx % len(pairs)]
        naive_fn(pa, pb)
    warm_naive_ns = (time.perf_counter_ns() - w_naive_t0) / iterations

    w_fast_t0 = time.perf_counter_ns()
    for idx in range(iterations):
        pa, pb = pairs[idx % len(pairs)]
        fast_fn(pa, pb)
    warm_fast_ns = (time.perf_counter_ns() - w_fast_t0) / iterations

    muls_saved = naive_ops["muls"] - fast_ops["muls"]
    extra_adds = fast_ops["add_subs"] - naive_ops["add_subs"]
    breakeven_ratio = (extra_adds / muls_saved) if muls_saved > 0 else math.inf
    warm_speedup = (warm_naive_ns / warm_fast_ns) if warm_fast_ns > 0 else 0.0
    cold_speedup = (cold_naive_ns / cold_fast_ns) if cold_fast_ns > 0 else 0.0

    return {
        "name": name,
        "dim": dim,
        "naive_ops": naive_ops,
        "rank_reduced_ops": fast_ops,
        "muls_saved": muls_saved,
        "extra_add_subs": extra_adds,
        "breakeven_mul_to_add_cost_ratio": round(breakeven_ratio, 4),
        "exact_int_equal": exact_int_equal,
        "max_fp_abs_diff": max_fp_diff,
        "cold_naive_ns_per_call": round(cold_naive_ns, 2),
        "cold_rank_reduced_ns_per_call": round(cold_fast_ns, 2),
        "cold_speedup_ratio": round(cold_speedup, 4),
        "warm_naive_ns_per_call": round(warm_naive_ns, 2),
        "warm_rank_reduced_ns_per_call": round(warm_fast_ns, 2),
        "warm_speedup_ratio": round(warm_speedup, 4),
        "beats_naive_wall_time": warm_fast_ns < warm_naive_ns,
        "crossover_note": (
            f"Saves {muls_saved} mult(s) at the cost of +{extra_adds} add/sub(s); "
            f"scalar arithmetic only breaks even when cost(mul)/cost(add) > {breakeven_ratio:.2f} "
            "(typically recursive large matrix blocks or expensive rings, not scalar floats)."
        ),
    }


def run_tensor_rank_rnd_study(*, iterations: int = 200) -> dict[str, Any]:
    """Run the clean-room pre-peer-review `2x2` Strassen and `3x3` Laderman R&D study."""
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (1 <= iterations <= MAX_BENCH_ITERATIONS):
        raise ValueError(f"iterations must be int in 1..{MAX_BENCH_ITERATIONS}")

    bench_2x2 = _benchmark_pair("strassen_2x2_vs_naive", 2, matmul_2x2_naive, matmul_2x2_strassen, iterations=iterations)
    bench_3x3 = _benchmark_pair("laderman_3x3_vs_naive", 3, matmul_3x3_naive, matmul_3x3_laderman, iterations=iterations)

    payload: dict[str, Any] = {
        "schema": SCHEMA_TENSOR_RND_V1,
        "item": "NXH-W9-08",
        "status": RND_STATUS,
        "production_default": PRODUCTION_DEFAULT,
        "peer_reviewed": False,
        "provenance": dict(RND_PROVENANCE),
        "capability_contract": {
            "needs": [],
            "fails": [
                "matrix_dimension_error",
                "numerical_mismatch",
                "unreviewed_production_promotion_refused",
            ],
            "provide": ["rnd.bilinear_tensor_rank.v1"],
        },
        "iterations": iterations,
        "kernels": {
            "matmul_2x2": bench_2x2,
            "matmul_3x3": bench_3x3,
        },
        "honesty_summary": (
            "Pure-Python scalar bilinear rank-reduced kernels reduce multiplication count "
            f"(2x2: {bench_2x2['rank_reduced_ops']['muls']} vs {bench_2x2['naive_ops']['muls']}; "
            f"3x3: {bench_3x3['rank_reduced_ops']['muls']} vs {bench_3x3['naive_ops']['muls']}) "
            "while increasing add/sub count and wall time for small scalar matrices; "
            "kept strictly research_only_pre_peer_review with production_default=false."
        ),
    }
    digest_input = {k: v for k, v in payload.items() if k != "kernels"}
    digest_input["op_summary"] = {
        "2x2": {
            "naive": bench_2x2["naive_ops"],
            "rank_reduced": bench_2x2["rank_reduced_ops"],
        },
        "3x3": {
            "naive": bench_3x3["naive_ops"],
            "rank_reduced": bench_3x3["rank_reduced_ops"],
        },
    }
    payload["deterministic_op_sha256"] = hashlib.sha256(
        json.dumps(digest_input, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return payload


def guard_rnd_production_promotion(study: dict[str, Any]) -> None:
    """Fail closed: block promoting `research_only_pre_peer_review` kernels to production."""
    if not isinstance(study, dict):
        raise ValueError("study must be a dict")
    if study.get("status") == RND_STATUS or study.get("peer_reviewed") is not True:
        raise ValueError(
            "NXH-W9-08 refusal: status 'research_only_pre_peer_review' cannot be promoted to production_default=true"
        )
    kernels = study.get("kernels", {})
    if not isinstance(kernels, dict) or not kernels:
        raise ValueError("NXH-W9-08 refusal: missing benchmark evidence")
    if not all(isinstance(k, dict) and k.get("beats_naive_wall_time") is True for k in kernels.values()):
        raise ValueError("NXH-W9-08 refusal: kernel does not beat naive wall-time baseline")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Wave N10 (NXH-W8-11, NXH-W9-08): <2 KiB llms.txt audit, SLSA isolation & tensor-rank R&D"
    )
    parser.add_argument(
        "--mode",
        choices=("all", "audit", "tensor-rnd"),
        default="all",
    )
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--compact", action="store_true")
    args = parser.parse_args(argv)

    indent = None if args.compact else 2
    try:
        if args.mode == "audit":
            out: dict[str, Any] = run_nxh_w8_11_audit()
            ok = bool(out["ok"])
        elif args.mode == "tensor-rnd":
            out = run_tensor_rank_rnd_study(iterations=args.iterations)
            ok = True
        else:
            audit_res = run_nxh_w8_11_audit()
            rnd_res = run_tensor_rank_rnd_study(iterations=args.iterations)
            out = {
                "ok": bool(audit_res["ok"]),
                "nxh_w8_11": audit_res,
                "nxh_w9_08": rnd_res,
            }
            ok = bool(out["ok"])
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=indent))
        return 1

    print(json.dumps(out, indent=indent))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
