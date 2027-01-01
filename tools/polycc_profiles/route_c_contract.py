#!/usr/bin/env python3
"""Route C Phase 1 lowering contract checker for nexus-polycc (stdlib only)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "profiles" / "bv2-to-polycc-c23-v1.json"
IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")


def load_route_c_contract(path: Path = CONTRACT_PATH) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != "nexus-polycc.bv2-to-c23.v1":
        raise ValueError("invalid schema in bv2-to-polycc-c23-v1.json")
    if doc.get("default_enabled") is not False:
        raise ValueError("Route C default_enabled must be false")
    if doc.get("dev_check_only") is not True or doc.get("release_blocked") is not True:
        raise ValueError("Route C polycc C23 bridge must remain dev_check_only and release_blocked")
    if not doc.get("release_fallback_compilers"):
        raise ValueError("release_fallback_compilers must be non-empty")
    return doc


def check_c23_lowering_allowed(
    ir_doc: dict[str, Any],
    *,
    opt_in: bool = False,
    release_mode: bool = False,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Return error strings (empty = allowed for fast dev-check)."""
    cfg = contract or load_route_c_contract()
    errs: list[str] = []
    if release_mode and cfg.get("release_blocked"):
        errs.append("polycc C23 bridge is dev_check_only; release requires " + "/".join(cfg["release_fallback_compilers"]))
    if not opt_in:
        errs.append("polycc-exp backend requires explicit opt_in=True (default_enabled: false)")
    if ir_doc.get("schema") != "bloodv2.ir.v1":
        errs.append("schema must be 'bloodv2.ir.v1'")
    mod = ir_doc.get("module")
    if not isinstance(mod, str) or not IDENT_RE.fullmatch(mod):
        errs.append(f"invalid module identifier: {mod!r}")
    allowed_kinds = set(cfg["allowed_expr_kinds"])
    max_depth = int(cfg["max_expr_depth"])

    def walk_expr(expr: Any, depth: int = 0) -> None:
        if depth > max_depth:
            errs.append(f"expression exceeds max depth {max_depth}")
            return
        if not isinstance(expr, dict) or expr.get("kind") not in allowed_kinds:
            errs.append(f"disallowed expr kind for C23 subset: {expr!r}")
            return
        if expr["kind"] in ("add", "sub", "mul"):
            walk_expr(expr.get("left"), depth + 1)
            walk_expr(expr.get("right"), depth + 1)

    funcs = ir_doc.get("functions")
    if not isinstance(funcs, list) or not funcs:
        errs.append("functions must be a non-empty list")
    else:
        for fn in funcs:
            if not isinstance(fn, dict) or not IDENT_RE.fullmatch(str(fn.get("name", ""))):
                errs.append("invalid function entry")
                continue
            if fn.get("needs") not in ([], None):
                errs.append(f"function {fn['name']} has non-empty needs; disallowed in pure C23 dev-check subset")
            if "body" in fn:
                walk_expr(fn["body"])
    return errs
