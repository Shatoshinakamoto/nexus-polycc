#!/usr/bin/env python3
"""PCC-ENT-07: Offline SARIF 2.1.0 structural validator & top-K deduplicator (stdlib only).

Enforces:
  - `version == "2.1.0"` and `$schema == "https://json.schemastore.org/sarif-2.1.0.json"`
  - Trademark guard (`driver.name` must never use the upstream trademarked name)
  - Normalized forward-slash URIs, positive `startLine`, allow-listed `level`
  - Top-K deduplication shrinking noisy diagnostic spew in LLM retry loops (`C_loop` `D` term)
"""
from __future__ import annotations

from typing import Any

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
VALID_LEVELS = {"error", "warning", "note", "none"}


def validate_sarif_210(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["sarif root must be an object"]
    if doc.get("version") != "2.1.0":
        errs.append("sarif version must be '2.1.0'")
    if doc.get("$schema") != SARIF_SCHEMA:
        errs.append(f"sarif $schema must be {SARIF_SCHEMA!r}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        errs.append("sarif runs must be a non-empty list")
        return errs
    for ri, run in enumerate(runs):
        if not isinstance(run, dict):
            errs.append(f"runs[{ri}] must be an object")
            continue
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        dname = driver.get("name", "")
        if not isinstance(dname, str) or not dname:
            errs.append(f"runs[{ri}].tool.driver.name missing")
        elif "ftlc" in dname.lower():
            errs.append(f"runs[{ri}].tool.driver.name violates trademark guard")
        results = run.get("results")
        if not isinstance(results, list):
            errs.append(f"runs[{ri}].results must be a list")
            continue
        for si, res in enumerate(results):
            if not isinstance(res, dict):
                errs.append(f"results[{si}] must be an object")
                continue
            if res.get("level") not in VALID_LEVELS:
                errs.append(f"results[{si}].level invalid: {res.get('level')!r}")
            msg = res.get("message", {}).get("text") if isinstance(res.get("message"), dict) else None
            if not isinstance(msg, str) or not msg.strip():
                errs.append(f"results[{si}].message.text missing")
            locs = res.get("locations", [])
            if not isinstance(locs, list):
                errs.append(f"results[{si}].locations must be a list")
                continue
            for li, loc in enumerate(locs):
                phys = loc.get("physicalLocation", {}) if isinstance(loc, dict) else {}
                uri = phys.get("artifactLocation", {}).get("uri", "") if isinstance(phys.get("artifactLocation"), dict) else ""
                if not isinstance(uri, str) or "\\" in uri or ".." in uri.split("/"):
                    errs.append(f"results[{si}].locations[{li}] bad uri: {uri!r}")
                line = phys.get("region", {}).get("startLine") if isinstance(phys.get("region"), dict) else None
                if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                    errs.append(f"results[{si}].locations[{li}] invalid startLine: {line!r}")
    return errs


def dedupe_sarif_top_k(doc: dict[str, Any], *, max_results: int = 10) -> dict[str, Any]:
    """Return a copy of a validated SARIF report with duplicate findings collapsed & capped."""
    errs = validate_sarif_210(doc)
    if errs:
        raise ValueError("invalid SARIF 2.1.0: " + "; ".join(errs))
    limit = max(1, min(64, int(max_results)))
    out_runs = []
    dropped_dups = 0
    truncated = 0
    for run in doc["runs"]:
        seen: set[tuple[Any, ...]] = set()
        kept: list[dict[str, Any]] = []
        for res in run["results"]:
            loc0 = res.get("locations", [{}])[0].get("physicalLocation", {}) if res.get("locations") else {}
            key = (
                res.get("ruleId"),
                res.get("level"),
                loc0.get("artifactLocation", {}).get("uri"),
                loc0.get("region", {}).get("startLine"),
                res["message"]["text"].strip().lower(),
            )
            if key in seen:
                dropped_dups += 1
                continue
            seen.add(key)
            if len(kept) < limit:
                kept.append(res)
            else:
                truncated += 1
        out_runs.append({**run, "results": kept})
    return {
        "version": doc["version"],
        "$schema": doc["$schema"],
        "runs": out_runs,
        "properties": {"dropped_duplicates": dropped_dups, "truncated": truncated, "max_results": limit},
    }
