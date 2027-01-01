#!/usr/bin/env python3
"""PCC-ENT-01: Differential `compile_commands.json` replay across 4 C/Kbuild profiles.

Profiles (self-contained, MIT-clean, zero external repo source copied):
  1. `sqlite_amalgamated_c11` — SQLite-style single-TU amalgamated C11 with macros & vtable structs.
  2. `curl_posix_winsock_c11` — curl-style conditional POSIX/WinSock C11 with `-I` header ordering.
  3. `zlib_c99` — zlib-style C99 streaming checksum & function-pointer table.
  4. `linux_kbuild_freestanding` — Linux Kbuild `-ffreestanding -fno-builtin` slice without libc.

Safety & Square Gate invariants:
  - `CCR-6`: `net.none`, argv-only (`shell=False`), strict token/path/traversal validation via
    `polycc_driver.ingest_compile_commands`.
  - Dual-Compiler Hard Rule: verifies `dev-check` vs `production` routing separately; dev-check
    is never promoted to release certification.
  - 0 false negatives: every profile includes a negative hard-error fixture that must fail and
    produce schema-valid SARIF 2.1.0 diagnostics (`sarif_gate.validate_sarif_210`).
  - Honest cold/warm timing separation (measured separately per compiler).
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from polycc_driver import ingest_compile_commands, normalize_sarif
from sarif_gate import dedupe_sarif_top_k, validate_sarif_210

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.write_temp", "cc.host_probe"],
    "fails": [
        "unsafe_compile_command",
        "sarif_invalid",
        "false_negative_hard_error",
        "compiler_disagreement",
    ],
    "provide": [
        "replay.compile_commands.v1",
        "replay.profiles.4",
    ],
}

PROFILE_NAMES = (
    "sqlite_amalgamated_c11",
    "curl_posix_winsock_c11",
    "zlib_c99",
    "linux_kbuild_freestanding",
)

_PROFILE_SOURCES: dict[str, dict[str, Any]] = {
    "sqlite_amalgamated_c11": {
        "flags": ["-std=c11", "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION=1", "-Wall", "-Wextra"],
        "files": {
            "sqlite_amalg.c": """\
#include <stddef.h>
#include <stdint.h>

#ifndef SQLITE_THREADSAFE
#define SQLITE_THREADSAFE 0
#endif

#define NEXUS_SQL_API static
#define NEXUS_SQL_MAX_PAGES (1024U)
#define NEXUS_SQL_ALIGN8(n) (((n) + 7U) & ~7U)

typedef struct nexus_sql_vfs {
    const char *name;
    int (*open_fn)(const char *path, uint32_t flags);
    int (*close_fn)(int fd);
} nexus_sql_vfs;

NEXUS_SQL_API int vfs_noop_open(const char *path, uint32_t flags) {
    (void)path;
    return (int)(flags & 1U);
}

NEXUS_SQL_API int vfs_noop_close(int fd) {
    return fd >= 0 ? 0 : -1;
}

int nexus_sqlite_style_probe(size_t req_bytes) {
    static const nexus_sql_vfs vfs = {"memvfs", vfs_noop_open, vfs_noop_close};
    size_t aligned = NEXUS_SQL_ALIGN8(req_bytes);
    if (aligned > NEXUS_SQL_MAX_PAGES * 4096U) {
        return -1;
    }
    int fd = vfs.open_fn("memory", SQLITE_THREADSAFE ? 1U : 0U);
    return vfs.close_fn(fd);
}
""",
            "sqlite_bad.c": """\
#include <stdint.h>
int nexus_sqlite_bad(void) {
    uint64_t x = undefined_sqlite_symbol_123();
    return (int)x;
}
""",
        },
        "good_file": "sqlite_amalg.c",
        "bad_file": "sqlite_bad.c",
        "include_dirs": ["."],
    },
    "curl_posix_winsock_c11": {
        "flags": ["-std=c11", "-Wall", "-Wextra"],
        "files": {
            "include/net_compat.h": """\
#ifndef NEXUS_NET_COMPAT_H
#define NEXUS_NET_COMPAT_H
#include <stdint.h>

#if defined(_WIN32)
typedef uintptr_t nexus_sock_t;
#define NEXUS_SOCK_INVALID ((nexus_sock_t)~(uintptr_t)0)
#define NEXUS_NET_BACKEND 1
#else
typedef int nexus_sock_t;
#define NEXUS_SOCK_INVALID (-1)
#define NEXUS_NET_BACKEND 2
#endif

typedef struct nexus_sock_ops {
    int backend_id;
    int (*is_valid)(nexus_sock_t s);
} nexus_sock_ops;

#endif
""",
            "net_core.c": """\
#include "net_compat.h"

static int sock_valid_impl(nexus_sock_t s) {
    return s != NEXUS_SOCK_INVALID ? 1 : 0;
}

int nexus_curl_style_probe(void) {
    static const nexus_sock_ops ops = {NEXUS_NET_BACKEND, sock_valid_impl};
    return ops.backend_id + ops.is_valid(NEXUS_SOCK_INVALID);
}
""",
            "net_bad.c": """\
#include "net_compat.h"
int nexus_curl_bad(void) {
    struct missing_tls_ctx ctx;
    return ctx.field;
}
""",
        },
        "good_file": "net_core.c",
        "bad_file": "net_bad.c",
        "include_dirs": ["include"],
    },
    "zlib_c99": {
        "flags": ["-std=c99", "-Wall", "-Wextra"],
        "files": {
            "zstream_mini.c": """\
#include <stddef.h>
#include <stdint.h>

typedef uint32_t (*nexus_checksum_fn)(uint32_t init, const uint8_t *buf, size_t len);

static uint32_t adler_step(uint32_t init, const uint8_t *buf, size_t len) {
    uint32_t a = init & 0xFFFFU;
    uint32_t b = (init >> 16) & 0xFFFFU;
    size_t i;
    for (i = 0U; i < len; ++i) {
        a = (a + buf[i]) % 65521U;
        b = (b + a) % 65521U;
    }
    return (b << 16) | a;
}

static uint32_t crc_fold(uint32_t init, const uint8_t *buf, size_t len) {
    uint32_t crc = init ^ 0xFFFFFFFFU;
    size_t i;
    int bit;
    for (i = 0U; i < len; ++i) {
        crc ^= buf[i];
        for (bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

uint32_t nexus_zlib_style_probe(const uint8_t *data, size_t len, int mode) {
    static const nexus_checksum_fn table[2] = {adler_step, crc_fold};
    return table[mode & 1](1U, data, len);
}
""",
            "zstream_bad.c": """\
#include <stdint.h>
uint32_t nexus_zlib_bad(void) {
    int a = "not_an_integer";
    return (uint32_t)a + missing_var;
}
""",
        },
        "good_file": "zstream_mini.c",
        "bad_file": "zstream_bad.c",
        "include_dirs": ["."],
    },
    "linux_kbuild_freestanding": {
        "flags": ["-std=c11", "-ffreestanding", "-fno-builtin", "-Wall", "-Wextra"],
        "files": {
            "kbuild_slice.c": """\
typedef unsigned long k_size_t;
typedef long k_ssize_t;

#if defined(__ELF__) && (defined(__GNUC__) || defined(__clang__))
#define K_INIT_SECTION __attribute__((section(".init.text")))
#else
#define K_INIT_SECTION
#endif

static k_size_t k_strnlen_local(const char *s, k_size_t maxlen) {
    k_size_t n = 0UL;
    while (n < maxlen && s[n] != '\\0') {
        n += 1UL;
    }
    return n;
}

K_INIT_SECTION k_ssize_t nexus_kbuild_probe(const char *msg, k_size_t cap) {
    if (msg == (const char *)0) {
        return -22L;
    }
    return (k_ssize_t)k_strnlen_local(msg, cap);
}
""",
            "kbuild_bad.c": """\
int nexus_kbuild_bad(void) {
    return undeclared_kbuild_symbol;
}
""",
        },
        "good_file": "kbuild_slice.c",
        "bad_file": "kbuild_bad.c",
        "include_dirs": ["."],
    },
}


def detect_c_compilers() -> list[str]:
    return [cc for cc in ("clang", "gcc") if shutil.which(cc)]


def build_compile_commands_for_profile(
    profile_name: str,
    profile_dir: Path,
    compiler_name: str = "clang",
) -> list[dict[str, Any]]:
    """Materialize a synthetic profile slice and return its `compile_commands.json` list."""
    if profile_name not in _PROFILE_SOURCES:
        raise ValueError(f"unknown replay profile: {profile_name!r}")
    spec = _PROFILE_SOURCES[profile_name]
    profile_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in spec["files"].items():
        dst = profile_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8", newline="\n")

    inc_args = [f"-I{inc}" for inc in spec["include_dirs"]]
    entries: list[dict[str, Any]] = []
    for key in ("good_file", "bad_file"):
        rel_src = spec[key]
        entries.append({
            "directory": profile_dir.as_posix(),
            "file": rel_src,
            "arguments": [compiler_name, *spec["flags"], *inc_args, "-c", rel_src],
        })
    return entries


def validate_and_normalize_replay_entries(
    entries: list[dict[str, Any]],
    *,
    mode: str = "dev-check",
) -> list[dict[str, Any]]:
    """In-process validator/normalizer for `compile_commands.json` replay (fuzz-safe, no subprocess)."""
    ingested = ingest_compile_commands(entries, mode=mode)
    normalized: list[dict[str, Any]] = []
    for item in ingested:
        argv = item["argv"]
        is_freestanding = "-ffreestanding" in argv
        normalized.append({
            **item,
            "freestanding": is_freestanding,
            "has_fno_builtin": "-fno-builtin" in argv,
        })
    return normalized


def _compile_entry(
    cc_path: str,
    entry: dict[str, Any],
    work_dir: Path,
    out_obj: Path,
) -> dict[str, Any]:
    """Run one validated entry against a host C compiler (argv-only, no shell)."""
    flags = [tok for tok in entry["argv"][1:] if tok != entry["file"] and tok != "-c"]
    resolved_flags: list[str] = []
    for tok in flags:
        if tok.startswith("-I"):
            inc_rel = tok[2:]
            resolved_flags.append(f"-I{(work_dir / inc_rel).as_posix()}")
        else:
            resolved_flags.append(tok)
    src_path = work_dir / entry["file"]
    cmd = [cc_path, *resolved_flags, "-c", str(src_path), "-o", str(out_obj)]

    t0 = time.perf_counter()
    p_cold = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t1 = time.perf_counter()
    subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
    warm_ms = round((time.perf_counter() - t1) * 1000.0, 2)

    sarif = normalize_sarif(p_cold.stderr or "", tool_name="nexus-polycc")
    sarif_errors = validate_sarif_210(sarif)
    sliced = dedupe_sarif_top_k(sarif, max_results=10)
    return {
        "file": entry["file"],
        "rc": p_cold.returncode,
        "cold_ms": cold_ms,
        "warm_ms": warm_ms,
        "sarif_210_valid": not sarif_errors,
        "sarif_errors": sarif_errors,
        "sarif_results": len(sliced["runs"][0]["results"]),
        "obj_bytes": out_obj.stat().st_size if p_cold.returncode == 0 and out_obj.is_file() else 0,
    }


def run_differential_replay(
    *,
    profiles: tuple[str, ...] = PROFILE_NAMES,
    compilers: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run differential `compile_commands.json` replay across the requested profiles."""
    ccs = compilers if compilers is not None else detect_c_compilers()
    cc_paths = {cc: (shutil.which(cc) or cc) for cc in ccs}
    reports: list[dict[str, Any]] = []
    false_negatives = 0
    disagreements = 0
    sarif_invalid = 0

    with tempfile.TemporaryDirectory(prefix="polycc_cc_replay_") as tmp:
        tmp_root = Path(tmp)
        for pname in profiles:
            pdir = tmp_root / pname
            primary_cc = ccs[0] if ccs else "clang"
            entries = build_compile_commands_for_profile(pname, pdir, compiler_name=primary_cc)
            dev_ingested = validate_and_normalize_replay_entries(entries, mode="dev-check")
            prod_ingested = validate_and_normalize_replay_entries(entries, mode="production")

            if dry_run or not ccs:
                status = "dry_run_validated" if dry_run else "skipped_missing_compiler"
                reports.append({
                    "profile": pname,
                    "status": status,
                    "entries": len(dev_ingested),
                    "dev_check_only_count": sum(1 for e in dev_ingested if e["dev_check_only"]),
                    "production_count": sum(1 for e in prod_ingested if not e["dev_check_only"]),
                    "freestanding": any(e["freestanding"] for e in dev_ingested),
                    "compilers": {},
                })
                continue

            spec = _PROFILE_SOURCES[pname]
            cc_results: dict[str, Any] = {}
            good_rcs: list[int] = []
            bad_rcs: list[int] = []
            for cc in ccs:
                good_entry = next(e for e in dev_ingested if e["file"] == spec["good_file"])
                bad_entry = next(e for e in dev_ingested if e["file"] == spec["bad_file"])
                good_out = tmp_root / f"{pname}_{cc}_good.o"
                bad_out = tmp_root / f"{pname}_{cc}_bad.o"
                good_res = _compile_entry(cc_paths[cc], good_entry, pdir, good_out)
                bad_res = _compile_entry(cc_paths[cc], bad_entry, pdir, bad_out)
                good_rcs.append(good_res["rc"])
                bad_rcs.append(bad_res["rc"])
                if not good_res["sarif_210_valid"] or not bad_res["sarif_210_valid"]:
                    sarif_invalid += 1
                if bad_res["rc"] == 0 or bad_res["sarif_results"] < 1:
                    false_negatives += 1
                cc_results[cc] = {"good": good_res, "bad": bad_res}

            if len(set(rc == 0 for rc in good_rcs)) > 1 or len(set(rc == 0 for rc in bad_rcs)) > 1:
                disagreements += 1
            profile_ok = (
                all(rc == 0 for rc in good_rcs)
                and all(rc != 0 for rc in bad_rcs)
                and all(
                    v["good"]["sarif_210_valid"] and v["bad"]["sarif_210_valid"] and v["bad"]["sarif_results"] >= 1
                    for v in cc_results.values()
                )
            )
            reports.append({
                "profile": pname,
                "status": "pass" if profile_ok else "fail",
                "entries": len(dev_ingested),
                "dev_check_only_count": sum(1 for e in dev_ingested if e["dev_check_only"]),
                "production_count": sum(1 for e in prod_ingested if not e["dev_check_only"]),
                "freestanding": any(e["freestanding"] for e in dev_ingested),
                "compilers": cc_results,
            })

    all_ok = (
        false_negatives == 0
        and disagreements == 0
        and sarif_invalid == 0
        and all(r["status"] in ("pass", "dry_run_validated", "skipped_missing_compiler") for r in reports)
    )
    return {
        "ok": all_ok,
        "schema": "nexus-polycc.compile-commands-replay.v1",
        "capability_contract": CAPABILITY_CONTRACT,
        "compilers": ccs,
        "verification_mode": "dry_run" if dry_run else ("host_differential" if ccs else "skipped_missing_compiler"),
        "profiles_count": len(reports),
        "false_negatives": false_negatives,
        "disagreements": disagreements,
        "sarif_invalid": sarif_invalid,
        "reports": reports,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PCC-ENT-01 differential compile_commands.json replay")
    ap.add_argument("--dry-run", action="store_true", help="Validate compile_commands without invoking compilers")
    ap.add_argument("--profiles", nargs="*", choices=PROFILE_NAMES, default=list(PROFILE_NAMES))
    args = ap.parse_args(argv)
    out = run_differential_replay(profiles=tuple(args.profiles), dry_run=args.dry_run)
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
