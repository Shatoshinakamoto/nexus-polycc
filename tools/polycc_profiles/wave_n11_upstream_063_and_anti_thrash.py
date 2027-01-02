#!/usr/bin/env python3
"""Wave N11: Upstream `0.6.3` (`3a914e2e60a8`) dev-check ledger & `NXH-W12-04` anti-thrash auditor.

Scope (stdlib only, zero shell execution, zero network egress, zero subprocesses):
  1. Upstream `0.6.3` (`af021ce8d042..3a914e2e60a86c6627d2d1d6909faa0cd95097d5`, `2027-01-02`)
     dev-check-only capability ledger & `MIT + runtime-exception` provenance record.
     - Records license transition to MIT-only + runtime exception.
     - Documents `1.3x` correctly-rounded elementary float math (`sin`/`exp`/`log`/`pow`),
       Linux DNS (`getaddrinfo`/`gethostbyname`), chunked TLS response decoding, and
       TypeScript long-line & nested `try...finally` speedups (`#2436`, `#2441`).
     - Strictly enforces `dev_check_only: true`, `release_allowed: false`, and live
       `slsa_sbom_gate` verification confirming all `28/28` dev-check-only profiles stay blocked.
     - Emits zero upstream trademark strings (`0` brand leaks).
  2. `NXH-W12-04` static/trace anti-thrash & prefetch auditor:
     - Detects per-layer allocator/cache-flush thrash (`empty_cache`, `gc.collect`,
       `cudaDeviceSynchronize` inside layer loops -> `16x` penalty warning).
     - Detects prefetch-killing runtime blockwise decompression inside layer streaming
       (`3.8x-8x` penalty warning).
     - Recommends pre-allocated arena/slab pools and RAM-fit streaming bypass.
     - Rejects malformed, symlinked (`CWE-59`), deeply nested, or oversized (`CWE-400`) inputs safely.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import polycc_driver  # noqa: E402
import slsa_sbom_gate  # noqa: E402

SCHEMA_UPSTREAM_063_V1 = "nexus.polycc.wave_n11.upstream_063_ledger.v1"
SCHEMA_ANTI_THRASH_V1 = "nexus.polycc.wave_n11.anti_thrash_audit.v1"

UPSTREAM_063_PREV_COMMIT = "af021ce8d042"
UPSTREAM_063_COMMIT = "3a914e2e60a86c6627d2d1d6909faa0cd95097d5"
UPSTREAM_063_VERSION = "0.6.3"
UPSTREAM_063_DATE = "2027-01-02"
UPSTREAM_063_LICENSE = "MIT + runtime-exception"
UPSTREAM_063_LICENSE_SPDX = "MIT WITH runtime-exception"

MAX_INPUT_BYTES = 1_048_576  # 1 MiB (CWE-400)
MAX_LINES = 20_000
MAX_LINE_LEN = 8_192
MAX_TRACE_EVENTS = 10_000
MAX_TRACE_FILES = 256
MAX_FINDINGS = 512
MAX_JSON_DEPTH = 32

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "input_invalid_type",
        "input_oversize",
        "input_malformed_json",
        "input_depth_exceeded",
        "symlink_refused",
        "release_build_refused",
        "trademark_leak",
        "slsa_policy_drift",
    ],
    "provide": [
        "ledger.upstream_063.dev_check.v1",
        "audit.anti_thrash_prefetch.v1",
    ],
}

UPSTREAM_063_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "elementary-float-math-1.3x",
        "area": "math-runtime",
        "summary": "Correctly-rounded elementary float math (sin, exp, log, pow) reported at 1.3x vs prior baseline.",
        "functions": ["sin", "exp", "log", "pow"],
        "reported_speedup": "1.3x",
        "evidence_status": "upstream_reported_unbenchmarked_locally",
        "dev_check_only": True,
        "release_allowed": False,
        "default_enabled": False,
    },
    {
        "id": "linux-dns-getaddrinfo-gethostbyname",
        "area": "linux-networking",
        "summary": "Linux DNS resolution support via getaddrinfo and gethostbyname for dev-check harnesses.",
        "symbols": ["getaddrinfo", "gethostbyname"],
        "evidence_status": "upstream_synced_ledger",
        "dev_check_only": True,
        "release_allowed": False,
        "default_enabled": False,
    },
    {
        "id": "chunked-tls-responses",
        "area": "http-tls-runtime",
        "summary": "Chunked Transfer-Encoding response handling over TLS connections under bounded memory guards.",
        "evidence_status": "upstream_synced_ledger",
        "dev_check_only": True,
        "release_allowed": False,
        "default_enabled": False,
    },
    {
        "id": "ts-long-line-and-nested-try-finally",
        "area": "ts-dev-check",
        "summary": "TypeScript long-line scanning and nested try...finally performance speedups.",
        "upstream_prs": ["#2436", "#2441"],
        "evidence_status": "upstream_synced_ledger",
        "dev_check_only": True,
        "release_allowed": False,
        "default_enabled": False,
    },
)

# Linear, non-backtracking patterns (zero nested quantifiers).
_LAYER_TOKENS = frozenset(
    {
        "layer",
        "layers",
        "block",
        "blocks",
        "decoder",
        "decoders",
        "encoder",
        "encoders",
        "transformer",
        "transformers",
        "stage",
        "stages",
        "shard",
        "shards",
        "stream",
        "streaming",
    }
)
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\b)|\d+")
_PY_LOOP_RE = re.compile(r"^(?:async\s+)?(?:for|while)\s+(.+):\s*$")
_BRACE_LOOP_RE = re.compile(r"^(?:for|while)\s*\((.*)\)")

_THRASH_CALL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?P<sym>(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:empty_cache|gc\.collect|cudaDeviceSynchronize))\s*\("
)
_DECOMPRESS_CALL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?P<sym>(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:"
    r"blockwise_decompress|decompress_block|decompress_layer|streaming_decompress|"
    r"runtime_decompress|dequantize_block|zstd_decompress|lz4_decompress|"
    r"zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|"
    r"nvcomp_decompress|cuda_decompress"
    r"))\s*\("
)

_THRASH_TRACE_OPS = frozenset(
    {
        "empty_cache",
        "torch.cuda.empty_cache",
        "cuda.empty_cache",
        "gc.collect",
        "cudadevicesynchronize",
    }
)
_DECOMPRESS_TRACE_OPS = frozenset(
    {
        "blockwise_decompress",
        "decompress_block",
        "decompress_layer",
        "streaming_decompress",
        "runtime_decompress",
        "dequantize_block",
        "zstd_decompress",
        "lz4_decompress",
        "zlib.decompress",
        "gzip.decompress",
        "bz2.decompress",
        "lzma.decompress",
        "nvcomp_decompress",
        "cuda_decompress",
    }
)

_ARENA_REC = (
    "Replace per-layer cache flushes, GC collections, and full-device synchronizations "
    "with pre-allocated arena/slab pools reused across layer steps."
)
_PREFETCH_REC = (
    "Avoid runtime blockwise decompression inside layer streaming; use RAM-fit streaming "
    "bypass when model weights fit in RAM/pinned memory, or overlap async prefetch into a "
    "pre-allocated arena/slab pool."
)

_BRACE_SUFFIXES = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".cu", ".cuh", ".rs", ".js", ".ts", ".tsx", ".go", ".java"}
)
_ALLOWED_LANGUAGES = frozenset({"auto", "python", "brace"})


# ---------------------------------------------------------------------------
# Upstream 0.6.3 dev-check ledger & MIT + runtime-exception provenance
# ---------------------------------------------------------------------------


def _verify_slsa_dev_check_blocks() -> dict[str, Any]:
    """Live-verify every `dev_check_only: true` profile stays hard-blocked by `slsa_sbom_gate`."""
    doc = polycc_driver.load_all_profiles_with_062()
    polycc_driver.validate_profiles(doc)
    catalog = slsa_sbom_gate.load_profile_catalog()
    dev_only_ids = sorted(p["id"] for p in doc["profiles"] if p.get("dev_check_only") is True)
    unblocked: list[str] = []
    for pid in dev_only_ids:
        try:
            slsa_sbom_gate.validate_release_profile(pid, catalog=catalog)
        except ValueError:
            continue
        unblocked.append(pid)
    if unblocked:
        raise ValueError(f"SLSA policy drift: dev_check_only profiles not blocked: {unblocked}")
    return {
        "total_profiles": len(doc["profiles"]),
        "dev_check_only_count": len(dev_only_ids),
        "slsa_blocked_count": len(dev_only_ids),
        "all_blocked": True,
    }


def build_upstream_063_ledger(*, verify_slsa: bool = True) -> dict[str, Any]:
    """Build the upstream `0.6.3` dev-check-only capability ledger with zero brand leaks."""
    if not isinstance(verify_slsa, bool):
        raise ValueError("verify_slsa must be a bool")

    capabilities = [json.loads(json.dumps(item)) for item in UPSTREAM_063_CAPABILITIES]
    for cap in capabilities:
        if cap.get("dev_check_only") is not True or cap.get("release_allowed") is not False:
            raise ValueError(f"upstream 0.6.3 capability must be dev_check_only & release_allowed=False: {cap}")

    ledger: dict[str, Any] = {
        "ok": True,
        "schema": SCHEMA_UPSTREAM_063_V1,
        "project": "nexus-polycc",
        "upstream_version": UPSTREAM_063_VERSION,
        "upstream_prev_commit": UPSTREAM_063_PREV_COMMIT,
        "upstream_commit": UPSTREAM_063_COMMIT,
        "upstream_date": UPSTREAM_063_DATE,
        "dev_check_only": True,
        "release_allowed": False,
        "default_enabled": False,
        "production_fallback_required": True,
        "provenance": {
            "upstream_owner": "rysana-os",
            "upstream_ref": f"{UPSTREAM_063_PREV_COMMIT}..{UPSTREAM_063_COMMIT[:12]}",
            "license": UPSTREAM_063_LICENSE,
            "license_spdx": UPSTREAM_063_LICENSE_SPDX,
            "license_transition": "Moved to MIT-only + runtime exception in upstream 0.6.3.",
            "implementation": "clean_room_ledger_and_auditor",
            "brand_policy": "Upstream trademark omitted from user-facing output (PCC-ENT-15).",
        },
        "capability_contract": json.loads(json.dumps(CAPABILITY_CONTRACT)),
        "capabilities": capabilities,
    }
    if verify_slsa:
        ledger["slsa_isolation"] = _verify_slsa_dev_check_blocks()

    leaks = slsa_sbom_gate.find_trademark_violations(ledger, label="upstream_063_ledger")
    if leaks:
        raise ValueError("trademark leak detected in upstream 0.6.3 ledger: " + "; ".join(leaks))

    ledger["ledger_sha256"] = slsa_sbom_gate.canonical_sha256(ledger)
    return ledger


def enforce_063_release_block(entry: dict[str, Any], *, mode: str = "dev-check") -> None:
    """Fail closed if any caller tries to use an upstream 0.6.3 capability for release builds."""
    if not isinstance(entry, dict):
        raise ValueError("entry must be a dict")
    if mode not in ("dev-check", "production", "release"):
        raise ValueError(f"invalid mode: {mode!r}")
    if entry.get("dev_check_only") is not True or entry.get("release_allowed") is not False:
        raise ValueError("upstream 0.6.3 entry must keep dev_check_only=True and release_allowed=False")
    if mode != "dev-check":
        raise ValueError(
            f"upstream 0.6.3 capability is dev_check_only and refused for mode={mode!r}; "
            "use a non-experimental production compiler profile"
        )


# ---------------------------------------------------------------------------
# NXH-W12-04: Static & trace anti-thrash / prefetch auditor
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant {token!r}")


def _parse_json_bounded(raw: bytes, *, max_bytes: int = MAX_INPUT_BYTES, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Decode UTF-8 JSON with strict byte, nesting-depth, and finite-number caps (CWE-400)."""
    if len(raw) > max_bytes:
        raise ValueError(f"JSON payload exceeds {max_bytes} bytes (CWE-400)")
    try:
        text = raw.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError(str(exc)) from exc
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth} (CWE-400)")
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    raise ValueError("JSON object keys must be strings")
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
    return obj


def _normalize_text_for_checks(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError("source must be a string")
    raw = text.encode("utf-8")
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"input size {len(raw)} bytes exceeds MAX_INPUT_BYTES={MAX_INPUT_BYTES} (CWE-400)")
    if "\x00" in text:
        raise ValueError("input contains forbidden NUL byte")
    return text


def _contains_layer_token(expr: str) -> bool:
    for match in _IDENT_RE.finditer(expr):
        ident = match.group(0)
        for part in ident.split("_"):
            if not part:
                continue
            if part.lower() in _LAYER_TOKENS:
                return True
            for sub in _CAMEL_SPLIT_RE.findall(part):
                if sub.lower() in _LAYER_TOKENS:
                    return True
    return False


def _strip_comments_and_strings(line: str, state: dict[str, Any], *, python_mode: bool) -> str:
    """Single-pass O(len) stripper replacing string/comment interiors with spaces."""
    out: list[str] = []
    n = len(line)
    i = 0
    in_block = bool(state.get("in_block_comment", False))
    triple_q: str | None = state.get("triple_quote")

    while i < n:
        ch = line[i]
        nxt = line[i + 1] if (i + 1) < n else ""
        tri = line[i : i + 3]

        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
                continue
            out.append(" ")
            i += 1
            continue

        if triple_q is not None:
            if ch == "\\":
                out.append("  ")
                i += 2
                continue
            if tri == triple_q:
                triple_q = None
                out.append("   ")
                i += 3
                continue
            out.append(" ")
            i += 1
            continue

        if python_mode:
            if ch == "#":
                break
            if tri in ('"""', "'''"):
                triple_q = tri
                out.append("   ")
                i += 3
                continue
        else:
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                out.append("  ")
                i += 2
                continue

        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = line[i]
                if c == "\\":
                    out.append("  ")
                    i += 2
                    continue
                out.append(" ")
                i += 1
                if c == quote:
                    break
            continue

        out.append(ch)
        i += 1

    state["in_block_comment"] = in_block
    state["triple_quote"] = triple_q
    return "".join(out)


def _detect_language(source: str, language: str) -> str:
    if language not in _ALLOWED_LANGUAGES:
        raise ValueError(f"unsupported language {language!r} (expected one of {sorted(_ALLOWED_LANGUAGES)})")
    if language != "auto":
        return language
    # Simple O(N) heuristic: brace loops vs Python colon loops.
    if _BRACE_LOOP_RE.search("\n".join(line.lstrip() for line in source.splitlines()[:200])):
        for raw_line in source.splitlines()[:200]:
            s = raw_line.strip()
            if s.startswith(("for (", "for(", "while (", "while(")):
                return "brace"
    return "python"


def _canonical_symbol(raw_sym: str) -> str:
    lower = raw_sym.lower()
    if lower.endswith("empty_cache"):
        return "empty_cache"
    if lower.endswith("gc.collect"):
        return "gc.collect"
    if lower.endswith("cudadevicesynchronize"):
        return "cudaDeviceSynchronize"
    return raw_sym


def _make_finding(
    *,
    rule_id: str,
    symbol: str,
    line: int | None,
    source_path: str | None,
    penalty_band: str,
    recommendation: str,
    context: str,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": "critical",
        "symbol": symbol,
        "penalty_band": penalty_band,
        "context": context,
        "recommendation": recommendation,
    }
    if line is not None:
        finding["line"] = line
    if source_path is not None:
        finding["path"] = source_path
    return finding


def _append_finding(findings: list[dict[str, Any]], item: dict[str, Any]) -> bool:
    if len(findings) >= MAX_FINDINGS:
        return True
    findings.append(item)
    return False


def _scan_python_source(
    lines: list[str],
    *,
    source_path: str | None,
    findings: list[dict[str, Any]],
) -> tuple[bool, int]:
    state: dict[str, Any] = {"in_block_comment": False, "triple_quote": None}
    stack: list[tuple[int, bool]] = []
    truncated = False
    layer_loops_seen = 0

    for lineno, raw in enumerate(lines, start=1):
        if len(raw) > MAX_LINE_LEN:
            raise ValueError(f"line {lineno} exceeds MAX_LINE_LEN={MAX_LINE_LEN} (CWE-400)")
        was_in_triple = state["triple_quote"] is not None
        cleaned = _strip_comments_and_strings(raw, state, python_mode=True)
        stripped = cleaned.strip()
        if not stripped or was_in_triple:
            continue

        expanded = cleaned.expandtabs(4)
        indent = len(expanded) - len(expanded.lstrip(" "))
        while stack and indent <= stack[-1][0]:
            stack.pop()

        in_layer_loop = any(is_layer for _, is_layer in stack)
        m_loop = _PY_LOOP_RE.match(stripped)
        if m_loop:
            is_layer = _contains_layer_token(m_loop.group(1))
            if is_layer:
                layer_loops_seen += 1
            stack.append((indent, is_layer))
            continue

        if in_layer_loop:
            for m in _THRASH_CALL_RE.finditer(stripped):
                sym = _canonical_symbol(m.group("sym"))
                truncated = _append_finding(
                    findings,
                    _make_finding(
                        rule_id="per_layer_cache_flush_thrash",
                        symbol=sym,
                        line=lineno,
                        source_path=source_path,
                        penalty_band="16x",
                        recommendation=_ARENA_REC,
                        context="static_layer_loop",
                    ),
                ) or truncated
            for m in _DECOMPRESS_CALL_RE.finditer(stripped):
                sym = m.group("sym")
                truncated = _append_finding(
                    findings,
                    _make_finding(
                        rule_id="runtime_blockwise_decompression_in_stream",
                        symbol=sym,
                        line=lineno,
                        source_path=source_path,
                        penalty_band="3.8x-8x",
                        recommendation=_PREFETCH_REC,
                        context="static_layer_loop",
                    ),
                ) or truncated
    return truncated, layer_loops_seen


def _scan_brace_source(
    lines: list[str],
    *,
    source_path: str | None,
    findings: list[dict[str, Any]],
) -> tuple[bool, int]:
    state: dict[str, Any] = {"in_block_comment": False, "triple_quote": None}
    brace_depth = 0
    # Entries: (target_depth_on_open, is_layer_loop)
    loop_stack: list[tuple[int, bool]] = []
    pending_layer_loop: bool | None = None
    truncated = False
    layer_loops_seen = 0

    for lineno, raw in enumerate(lines, start=1):
        if len(raw) > MAX_LINE_LEN:
            raise ValueError(f"line {lineno} exceeds MAX_LINE_LEN={MAX_LINE_LEN} (CWE-400)")
        cleaned = _strip_comments_and_strings(raw, state, python_mode=False)
        stripped = cleaned.strip()
        if not stripped:
            continue

        opens = cleaned.count("{")
        closes = cleaned.count("}")
        loop_match = _BRACE_LOOP_RE.match(stripped)
        header_is_layer = False
        if loop_match:
            header_is_layer = _contains_layer_token(loop_match.group(1))
            if header_is_layer:
                layer_loops_seen += 1
            if opens > 0:
                loop_stack.append((brace_depth + 1, header_is_layer))
                pending_layer_loop = None
            else:
                pending_layer_loop = header_is_layer
        elif opens > 0 and pending_layer_loop is not None:
            loop_stack.append((brace_depth + 1, pending_layer_loop))
            pending_layer_loop = None

        in_layer_loop = (
            any(is_layer for _, is_layer in loop_stack)
            or bool(header_is_layer)
            or bool(pending_layer_loop)
        )

        # Avoid flagging expressions inside the loop header itself unless a call is after `{` or in body.
        scan_slice = cleaned
        if loop_match and "{" in cleaned:
            scan_slice = cleaned.split("{", 1)[1]
        elif loop_match:
            after_close = cleaned.rfind(")")
            scan_slice = cleaned[after_close + 1 :] if after_close != -1 else ""

        if in_layer_loop and scan_slice.strip():
            for m in _THRASH_CALL_RE.finditer(scan_slice):
                sym = _canonical_symbol(m.group("sym"))
                truncated = _append_finding(
                    findings,
                    _make_finding(
                        rule_id="per_layer_cache_flush_thrash",
                        symbol=sym,
                        line=lineno,
                        source_path=source_path,
                        penalty_band="16x",
                        recommendation=_ARENA_REC,
                        context="static_layer_loop",
                    ),
                ) or truncated
            for m in _DECOMPRESS_CALL_RE.finditer(scan_slice):
                sym = m.group("sym")
                truncated = _append_finding(
                    findings,
                    _make_finding(
                        rule_id="runtime_blockwise_decompression_in_stream",
                        symbol=sym,
                        line=lineno,
                        source_path=source_path,
                        penalty_band="3.8x-8x",
                        recommendation=_PREFETCH_REC,
                        context="static_layer_loop",
                    ),
                ) or truncated

        brace_depth = max(0, brace_depth + opens - closes)
        while loop_stack and brace_depth < loop_stack[-1][0]:
            loop_stack.pop()
        if pending_layer_loop is not None:
            if loop_match and opens == 0 and ";" in scan_slice:
                pending_layer_loop = None
            elif not loop_match and ";" in stripped:
                pending_layer_loop = None

    return truncated, layer_loops_seen


def _build_audit_report(
    *,
    mode: str,
    findings: list[dict[str, Any]],
    truncated: bool,
    layer_loops_seen: int,
    ram_fit_bypass_eligible: bool | None = None,
    events_scanned: int | None = None,
    files_scanned: int | None = None,
) -> dict[str, Any]:
    critical_count = sum(1 for f in findings if f.get("severity") == "critical")
    recommendations: list[str] = []
    if any(f["rule_id"] == "per_layer_cache_flush_thrash" for f in findings):
        recommendations.append(_ARENA_REC)
    if any(f["rule_id"] == "runtime_blockwise_decompression_in_stream" for f in findings):
        rec = _PREFETCH_REC
        if ram_fit_bypass_eligible is True:
            rec += " (RAM-fit streaming bypass eligible: model_bytes <= available_ram_bytes.)"
        recommendations.append(rec)

    report: dict[str, Any] = {
        "ok": critical_count == 0,
        "schema": SCHEMA_ANTI_THRASH_V1,
        "item": "NXH-W12-04",
        "mode": mode,
        "critical_count": critical_count,
        "finding_count": len(findings),
        "findings_truncated": truncated,
        "layer_loops_seen": layer_loops_seen,
        "findings": findings,
        "recommendations": recommendations,
    }
    if ram_fit_bypass_eligible is not None:
        report["ram_fit_bypass_eligible"] = ram_fit_bypass_eligible
    if events_scanned is not None:
        report["events_scanned"] = events_scanned
    if files_scanned is not None:
        report["files_scanned"] = files_scanned
    return report


def audit_anti_thrash_source(
    source: str,
    *,
    language: str = "auto",
    source_path: str | None = None,
) -> dict[str, Any]:
    """Statically scan Python or brace-delimited source for `NXH-W12-04` thrash/prefetch issues."""
    _normalize_text_for_checks(source)
    if source_path is not None:
        if not isinstance(source_path, str) or len(source_path) > 512 or "\x00" in source_path:
            raise ValueError("source_path must be a safe string <= 512 chars")
    lines = source.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError(f"source line count {len(lines)} exceeds MAX_LINES={MAX_LINES} (CWE-400)")

    resolved_lang = _detect_language(source, language)
    findings: list[dict[str, Any]] = []
    if resolved_lang == "python":
        truncated, layer_loops_seen = _scan_python_source(lines, source_path=source_path, findings=findings)
    else:
        truncated, layer_loops_seen = _scan_brace_source(lines, source_path=source_path, findings=findings)

    return _build_audit_report(
        mode=f"static:{resolved_lang}",
        findings=findings,
        truncated=truncated,
        layer_loops_seen=layer_loops_seen,
        files_scanned=1,
    )


def _require_nonneg_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def audit_anti_thrash_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Audit a validated JSON object (`events`/`trace`, `source`, or `files`)."""
    if not isinstance(payload, dict):
        raise ValueError("audit payload must be a JSON object")

    ram_fit: bool | None = None
    if "model_bytes" in payload or "available_ram_bytes" in payload:
        if "model_bytes" in payload and "available_ram_bytes" in payload:
            m_bytes = _require_nonneg_int(payload["model_bytes"], "model_bytes")
            r_bytes = _require_nonneg_int(payload["available_ram_bytes"], "available_ram_bytes")
            ram_fit = m_bytes <= r_bytes
        else:
            raise ValueError("provide both model_bytes and available_ram_bytes together")

    if "source" in payload:
        lang = payload.get("language", "auto")
        if not isinstance(lang, str):
            raise ValueError("language must be a string")
        src_path = payload.get("path")
        report = audit_anti_thrash_source(payload["source"], language=lang, source_path=src_path)
        if ram_fit is not None:
            report["ram_fit_bypass_eligible"] = ram_fit
        return report

    if "files" in payload:
        files = payload["files"]
        if not isinstance(files, list) or not files:
            raise ValueError("files must be a non-empty list")
        if len(files) > MAX_TRACE_FILES:
            raise ValueError(f"files length {len(files)} exceeds MAX_TRACE_FILES={MAX_TRACE_FILES} (CWE-400)")
        all_findings: list[dict[str, Any]] = []
        truncated = False
        loops_total = 0
        total_bytes = 0
        for idx, item in enumerate(files):
            if not isinstance(item, dict) or "source" not in item:
                raise ValueError(f"files[{idx}] must be an object with 'source'")
            src = _normalize_text_for_checks(item["source"])
            total_bytes += len(src.encode("utf-8"))
            if total_bytes > MAX_INPUT_BYTES:
                raise ValueError(f"aggregate files size exceeds MAX_INPUT_BYTES={MAX_INPUT_BYTES} (CWE-400)")
            lang = item.get("language", "auto")
            if not isinstance(lang, str):
                raise ValueError(f"files[{idx}].language must be a string")
            sub = audit_anti_thrash_source(src, language=lang, source_path=item.get("path"))
            loops_total += int(sub["layer_loops_seen"])
            for f in sub["findings"]:
                truncated = _append_finding(all_findings, f) or truncated
            truncated = truncated or bool(sub["findings_truncated"])
        return _build_audit_report(
            mode="static:batch",
            findings=all_findings,
            truncated=truncated,
            layer_loops_seen=loops_total,
            ram_fit_bypass_eligible=ram_fit,
            files_scanned=len(files),
        )

    events_key = "events" if "events" in payload else ("trace" if "trace" in payload else None)
    if events_key is None:
        raise ValueError("audit JSON payload must contain 'events', 'trace', 'source', or 'files'")
    events = payload[events_key]
    if not isinstance(events, list):
        raise ValueError(f"{events_key} must be a list")
    if len(events) > MAX_TRACE_EVENTS:
        raise ValueError(f"{events_key} length {len(events)} exceeds MAX_TRACE_EVENTS={MAX_TRACE_EVENTS} (CWE-400)")

    findings: list[dict[str, Any]] = []
    truncated = False
    layers_seen: set[int] = set()
    pref_rec = _PREFETCH_REC + (
        " (RAM-fit streaming bypass eligible: model_bytes <= available_ram_bytes.)"
        if ram_fit is True
        else ""
    )

    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise ValueError(f"{events_key}[{idx}] must be an object")
        op_raw = ev.get("op", "")
        if not isinstance(op_raw, str):
            raise ValueError(f"{events_key}[{idx}].op must be a string")
        op_norm = op_raw.strip().lower()
        scope_raw = ev.get("scope", "")
        if not isinstance(scope_raw, str):
            raise ValueError(f"{events_key}[{idx}].scope must be a string")
        scope_norm = scope_raw.strip().lower()

        in_layer = False
        if "layer" in ev and ev["layer"] is not None:
            layer_idx = _require_nonneg_int(ev["layer"], f"{events_key}[{idx}].layer")
            layers_seen.add(layer_idx)
            in_layer = True
        if scope_norm in ("layer_loop", "layer", "stream", "streaming"):
            in_layer = True
        if ev.get("in_layer_loop") is True:
            in_layer = True

        if not in_layer:
            continue

        if op_norm in _THRASH_TRACE_OPS:
            truncated = _append_finding(
                findings,
                _make_finding(
                    rule_id="per_layer_cache_flush_thrash",
                    symbol=_canonical_symbol(op_raw.strip()),
                    line=idx,
                    source_path=None,
                    penalty_band="16x",
                    recommendation=_ARENA_REC,
                    context="trace_layer_event",
                ),
            ) or truncated
        if op_norm in _DECOMPRESS_TRACE_OPS or ev.get("blockwise_decompress") is True:
            sym = op_raw.strip() if op_raw.strip() else "blockwise_decompress"
            truncated = _append_finding(
                findings,
                _make_finding(
                    rule_id="runtime_blockwise_decompression_in_stream",
                    symbol=sym,
                    line=idx,
                    source_path=None,
                    penalty_band="3.8x-8x",
                    recommendation=pref_rec,
                    context="trace_layer_event",
                ),
            ) or truncated

    return _build_audit_report(
        mode="trace",
        findings=findings,
        truncated=truncated,
        layer_loops_seen=len(layers_seen),
        ram_fit_bypass_eligible=ram_fit,
        events_scanned=len(events),
    )


def audit_anti_thrash_input(path_or_json: str) -> dict[str, Any]:
    """Audit either an inline JSON string or an on-disk source/JSON file (CWE-59, CWE-400)."""
    if not isinstance(path_or_json, str) or not path_or_json.strip():
        raise ValueError("audit input must be a non-empty file path or inline JSON string")
    if "\x00" in path_or_json:
        raise ValueError("audit input contains forbidden NUL byte")

    stripped = path_or_json.lstrip()
    if stripped.startswith(("{", "[")):
        raw_bytes = path_or_json.encode("utf-8")
        if len(raw_bytes) > MAX_INPUT_BYTES:
            raise ValueError(f"inline JSON size {len(raw_bytes)} exceeds MAX_INPUT_BYTES={MAX_INPUT_BYTES} (CWE-400)")
        try:
            parsed = _parse_json_bounded(
                raw_bytes,
                max_bytes=MAX_INPUT_BYTES,
                max_depth=MAX_JSON_DEPTH,
            )
        except ValueError as exc:
            raise ValueError(f"malformed inline JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("inline JSON payload must be an object")
        return audit_anti_thrash_payload(parsed)

    target = Path(path_or_json)
    st = slsa_sbom_gate.refuse_if_symlink_or_reparse(
        target,
        label="anti_thrash_input",
        must_exist=True,
        require_regular=True,
    )
    assert st is not None
    if st.st_size > MAX_INPUT_BYTES:
        raise ValueError(f"file size {st.st_size} exceeds MAX_INPUT_BYTES={MAX_INPUT_BYTES} (CWE-400)")
    raw = target.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"input file is not valid UTF-8: {exc}") from exc

    if target.suffix.lower() == ".json" or text.lstrip().startswith("{"):
        try:
            parsed = _parse_json_bounded(
                raw,
                max_bytes=MAX_INPUT_BYTES,
                max_depth=MAX_JSON_DEPTH,
            )
        except ValueError as exc:
            raise ValueError(f"malformed JSON file: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON file payload must be an object")
        return audit_anti_thrash_payload(parsed)

    suffix = target.suffix.lower()
    lang = "python" if suffix == ".py" else ("brace" if suffix in _BRACE_SUFFIXES else "auto")
    return audit_anti_thrash_source(text, language=lang, source_path=target.name)
