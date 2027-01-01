#!/usr/bin/env python3
"""PCC-ENT-14: Deterministic seeded mutation fuzzer for `nexus-polycc` contracts.

Targets (in-process, zero subprocess spawn, stdlib only):
  1. `polycc_driver` (`ingest_compile_commands`, `normalize_sarif`)
  2. `bv2_bridge` (`check_bv2_ir_in_process`)
  3. `route_c_contract` (`check_c23_lowering_allowed`)
  4. `compile_commands_replay` (`validate_and_normalize_replay_entries`)

Enforces:
  - 0 unhandled exceptions across all mutated cases.
  - `release_mode=True` on `bv2_bridge` and `route_c_contract` ALWAYS returns >= 1 diagnostic/error.
  - Any accepted `compile_commands` entry contains zero NUL/CR/LF and zero `..` segments.
  - Any accepted `normalize_sarif` or `bv2_bridge` output matches version `2.1.0` with no trademark leak.
"""
from __future__ import annotations

import argparse
import json
import random
import time
from typing import Any

from bv2_bridge import check_bv2_ir_in_process
from compile_commands_replay import validate_and_normalize_replay_entries
from polycc_driver import MAX_TOKEN_LEN, ingest_compile_commands, normalize_sarif
from route_c_contract import check_c23_lowering_allowed, load_route_c_contract

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": [],
    "fails": [
        "unhandled_exception",
        "invariant_violation",
        "brand_leak",
        "release_bypass",
    ],
    "provide": [
        "fuzz.polycc_contracts.v1",
        "fuzz.cli_iterations",
    ],
}

DEFAULT_SEED = 20270101
DEFAULT_ITERATIONS = 5_000
_BRAND = "f" + "tlc"

_COMPILERS = ("clang", "gcc", "cl.exe", "cc", "/usr/bin/clang", "g++")
_SAFE_FLAGS = ("-std=c11", "-std=c99", "-std=c2x", "-Wall", "-Wextra", "-ffreestanding", "-fno-builtin", "-Iinclude", "-O2", "-DNDEBUG")
_ADV_TOKENS = (
    "../secret.c",
    "..\\win.ini",
    "-Isrc/../../etc",
    "-o..\\pwn.o",
    "--sysroot=../bad",
    "a.c;id",
    "a.c|cat",
    "$(whoami)",
    "`uname`",
    "a.c\x00.c",
    "a.c\nrm",
    "a.c\rdir",
    "",
    "   ",
    "@" + "resp.rsp",
    "*.c",
    "~root",
    "A" * (MAX_TOKEN_LEN + 8),
)
_IR_KINDS = ("int", "var", "add", "sub", "mul", "inline_asm", "call", "syscall", None, 123)
_SARIF_LINES = (
    "src/a.c:10:2: warning: unused var",
    "C:\\src\\b.c:7: fatal error: missing header",
    "weird:line:without:severity",
    "../evil.c:1:1: error: traversal",
    "src/ok.c:0: error: zero line",
    "src/ok.c:999999: note: info message",
    "",
    "a:1:2: error: " + ("x" * 120),
)


def _mutate_expr(rng: random.Random, depth: int = 0) -> Any:
    if depth >= 10:
        return {"kind": "int", "value": rng.randint(-100, 100)}
    choice = rng.randrange(5)
    if choice == 0:
        return {"kind": "int", "value": rng.choice((0, 42, -1, 1 << 40, True, "bad"))}
    if choice == 1:
        return {"kind": "var", "name": rng.choice(("x", "a", "BAD", "a;b", 99, None))}
    if choice == 2:
        return {
            "kind": rng.choice(("add", "sub", "mul")),
            "left": _mutate_expr(rng, depth + 1),
            "right": _mutate_expr(rng, depth + 1),
        }
    if choice == 3:
        return {"kind": rng.choice(_IR_KINDS), "code": "nop"}
    return rng.choice((None, "str", 42, [], {}))


def _fuzz_driver_case(rng: random.Random) -> dict[str, Any]:
    mode = rng.choice(("dev-check", "production", "invalid_mode"))
    kind = rng.randrange(6)
    if kind == 0:
        entry: Any = {
            "directory": rng.choice(("/work", "C:\\work", "../escape", "/work;id", "", 123, None)),
            "file": rng.choice(("src/main.c", "src/a..b.c", "../secret.c", "bad|file.c", "")),
            "arguments": [rng.choice(_COMPILERS), rng.choice(_SAFE_FLAGS), rng.choice(_ADV_TOKENS)],
        }
    elif kind == 1:
        entry = {
            "directory": "/work",
            "file": "src/main.c",
            "command": f"{rng.choice(_COMPILERS)} {rng.choice(_SAFE_FLAGS)} {rng.choice(_ADV_TOKENS)}",
        }
    elif kind == 2:
        entry = {
            "directory": "/work",
            "file": "src/main.c",
            "arguments": [rng.choice(_COMPILERS), *rng.choices(_SAFE_FLAGS, k=rng.randint(0, 6)), "src/main.c"],
        }
    elif kind == 3:
        entry = rng.choice(({}, {"arguments": []}, {"arguments": "clang a.c"}, {"arguments": [1, 2]}, "not_dict", None, 42))
    elif kind == 4:
        entry = {
            "directory": "/work",
            "file": "src/main.c",
            "arguments": ["clang"] + ["-Wall"] * rng.choice((1, 10, 513)),
        }
    else:
        entry = {
            "directory": "/work",
            "file": "src/a.c",
            "command": 'clang "unclosed',
        }
    entries: Any = [entry] if rng.random() < 0.94 else rng.choice(("bad_list", [], [entry, entry]))
    try:
        res = ingest_compile_commands(entries, mode=mode)
    except ValueError:
        return {"outcome": "rejected"}
    for item in res:
        for tok in item["argv"]:
            if "\x00" in tok or "\n" in tok or "\r" in tok or ".." in tok.replace("\\", "/").split("/"):
                raise AssertionError(f"invariant violation in accepted argv token: {tok!r}")
    return {"outcome": "accepted"}


def _fuzz_sarif_case(rng: random.Random) -> dict[str, Any]:
    raw = "\n".join(rng.choices(_SARIF_LINES, k=rng.randint(0, 4)))
    tool_name = rng.choice(("nexus-polycc", "nexus-checker", _BRAND.upper(), f"my-{_BRAND}", "polycc"))
    try:
        sarif = normalize_sarif(raw, tool_name=tool_name)
    except ValueError:
        return {"outcome": "rejected"}
    dname = sarif["runs"][0]["tool"]["driver"]["name"]
    if sarif.get("version") != "2.1.0" or _BRAND in dname.lower():
        raise AssertionError(f"SARIF invariant violation for tool_name={tool_name!r}")
    return {"outcome": "accepted"}


def _fuzz_route_c_case(rng: random.Random, contract: dict[str, Any]) -> dict[str, Any]:
    opt_in = rng.choice((True, False))
    release_mode = rng.choice((True, False))
    ir_doc: dict[str, Any] = {
        "schema": rng.choice(("bloodv2.ir.v1", "bad.schema", None)),
        "module": rng.choice(("math_leaf", "BadMod", "a\nb", "", 123, None)),
        "functions": rng.choice((
            [],
            None,
            "not_list",
            [
                {
                    "name": rng.choice(("fn_ok", "BAD", "a;b", "")),
                    "needs": rng.choice(([], None, ["fs.rw"], ["net.http"])),
                    "body": _mutate_expr(rng),
                }
            ],
            ["bad_entry"],
        )),
    }
    errs = check_c23_lowering_allowed(ir_doc, opt_in=opt_in, release_mode=release_mode, contract=contract)
    if not isinstance(errs, list):
        raise AssertionError("route_c_contract must return a list")
    if release_mode and not errs:
        raise AssertionError("release_mode=True bypassed Route C hard block")
    if not opt_in and not errs:
        raise AssertionError("opt_in=False bypassed Route C default_enabled=false guard")
    return {"outcome": "rejected" if errs else "accepted"}


def _fuzz_bv2_bridge_case(rng: random.Random) -> dict[str, Any]:
    release_mode = rng.choice((True, False))
    if rng.random() < 0.15:
        ir_doc: Any = rng.choice((None, "not_a_dict", 42, [], {"schema": "bloodv2.ir.v1"}))
    else:
        ir_doc = {
            "schema": rng.choice(("bloodv2.ir.v1", "wrong.v0", None, 123)),
            "module": rng.choice(("math_mod", "BadMod", "ok\n", "evil;cmd", "", None, 99)),
            "functions": rng.choice((
                [],
                None,
                "not_a_list",
                ["non_dict_fn", None],
                [
                    {
                        "name": rng.choice(("fn_ok", "BadName", "fn\n", "a;b", "", None)),
                        "needs": rng.choice(([], None, ["net.http"], ["fs.rw"])),
                        "body": _mutate_expr(rng),
                    }
                ],
            )),
        }
    sarif = check_bv2_ir_in_process(ir_doc, uri="fuzz.bv2.json", release_mode=release_mode)
    if sarif.get("version") != "2.1.0":
        raise AssertionError("bv2_bridge returned non-2.1.0 SARIF")
    dname = sarif["runs"][0]["tool"]["driver"]["name"]
    if _BRAND in dname.lower():
        raise AssertionError(f"bv2_bridge brand leak in driver name: {dname!r}")
    results = sarif["runs"][0]["results"]
    if release_mode and not results:
        raise AssertionError("release_mode=True bypassed bv2_bridge dev-check-only hard block")
    return {"outcome": "rejected" if results else "accepted"}


def _fuzz_replay_case(rng: random.Random) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "directory": rng.choice(("/work", "C:\\tmp", "../bad", "/work\nid")),
        "file": rng.choice(("zstream.c", "net_core.c", "../evil.c", "bad;file.c")),
        "arguments": [
            rng.choice(_COMPILERS),
            rng.choice(("-std=c11", "-std=c99", "-ffreestanding", "-fno-builtin", "-DSQLITE_THREADSAFE=1")),
            rng.choice(("zstream.c", "../escape.c", "a.c|id", "-Iinclude", "-I../sys")),
        ],
    }
    mode = rng.choice(("dev-check", "production"))
    try:
        res = validate_and_normalize_replay_entries([entry], mode=mode)
    except ValueError:
        return {"outcome": "rejected"}
    for item in res:
        if mode == "production" and item["dev_check_only"]:
            raise AssertionError("production mode returned dev_check_only=True")
    return {"outcome": "accepted"}


def run_fuzz_suite(*, iterations: int = DEFAULT_ITERATIONS, seed: int = DEFAULT_SEED) -> dict[str, Any]:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    rng = random.Random(seed)
    contract = load_route_c_contract()
    counts = {
        "polycc_driver": 0,
        "bv2_bridge": 0,
        "route_c_contract": 0,
        "compile_commands_replay": 0,
        "normalize_sarif": 0,
    }
    outcomes = {"accepted": 0, "rejected": 0}
    unhandled: list[dict[str, Any]] = []
    invariant_failures: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    for idx in range(iterations):
        slot = idx % 5
        target = (
            "polycc_driver",
            "bv2_bridge",
            "route_c_contract",
            "compile_commands_replay",
            "normalize_sarif",
        )[slot]
        counts[target] += 1
        try:
            if slot == 0:
                res = _fuzz_driver_case(rng)
            elif slot == 1:
                res = _fuzz_bv2_bridge_case(rng)
            elif slot == 2:
                res = _fuzz_route_c_case(rng, contract)
            elif slot == 3:
                res = _fuzz_replay_case(rng)
            else:
                res = _fuzz_sarif_case(rng)
            outcomes[res["outcome"]] += 1
        except AssertionError as exc:
            invariant_failures.append({"iteration": idx, "target": target, "error": str(exc)})
            if len(invariant_failures) >= 10:
                break
        except Exception as exc:  # pragma: no cover - defensive guard
            unhandled.append({"iteration": idx, "target": target, "error": f"{type(exc).__name__}: {exc}"})
            if len(unhandled) >= 10:
                break

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    ips = round(iterations / max(elapsed_ms / 1000.0, 1e-6), 1)
    ok = (not unhandled) and (not invariant_failures)
    return {
        "ok": ok,
        "schema": "nexus-polycc.contract-fuzz.v1",
        "capability_contract": CAPABILITY_CONTRACT,
        "seed": seed,
        "iterations": iterations,
        "targets": counts,
        "outcomes": outcomes,
        "unhandled_exceptions": len(unhandled),
        "invariant_failures": len(invariant_failures),
        "sample_unhandled": unhandled,
        "sample_invariant_failures": invariant_failures,
        "elapsed_ms": elapsed_ms,
        "iterations_per_sec": ips,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PCC-ENT-14 deterministic mutation fuzzer for nexus-polycc contracts")
    ap.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv)
    out = run_fuzz_suite(iterations=args.iterations, seed=args.seed)
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
