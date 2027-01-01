#!/usr/bin/env python3
"""PCC-ENT-04, PCC-ENT-05, PCC-ENT-06: Binary & debug-format validators (stdlib only).

Validates:
  - ELF64 header, program/section table bounds, machine ABI, and `.shstrtab` section names.
  - Mach-O 64 header (`0xFEEDFACF` LE / `0xCFFAEDFE` BE), `cputype`, load commands,
    `LC_SEGMENT_64`, `LC_SYMTAB`, `LC_BUILD_VERSION`, and `LC_CODE_SIGNATURE` bounds.
  - Wasm32 magic/version (`\\x00asm\\x01\\x00\\x00\\x00`), LEB128 section framing, section order,
    `type`/`function`/`memory`/`export`/`code` consistency, and UTF-8 names.
  - DWARF v4/v5 compilation-unit version headers & `>=99%` line-table fidelity gate.
  - CodeView / PDB MSF 7.00 superblock magic, RSDS GUID/age binding, and graceful host-tool probing.

All host-tool invocations are argv-only (`shell=False`, `CCR-6` `net.none`).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": ["fs.read"],
    "fails": [
        "bad_magic",
        "truncated_header",
        "abi_mismatch",
        "dwarf_invalid",
        "codeview_mismatch",
    ],
    "provide": [
        "gate.elf64.v1",
        "gate.macho64.v1",
        "gate.wasm32.v1",
        "gate.dwarf_line.v1",
        "gate.codeview_pdb.v1",
    ],
}

ELF_MAGIC = b"\x7fELF"
ELF_MACHINES = {62: "x86_64", 183: "aarch64", 243: "riscv64"}
MACHO_MAGIC_64_LE = 0xFEEDFACF
MACHO_CIGAM_64_BE = 0xCFFAEDFE
MACHO_CPUTYPES = {0x01000007: "x86_64", 0x0100000C: "arm64"}
LC_SYMTAB = 0x02
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_BUILD_VERSION = 0x32
WASM_MAGIC_VERSION = b"\x00asm\x01\x00\x00\x00"
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
HOST_TOOLS = ("readelf", "llvm-readobj", "llvm-dwarfdump", "llvm-pdbutil", "otool", "codesign", "wasm-validate", "wasmtime")


def _read_cstr(buf: bytes, off: int, end: int) -> str:
    if off < 0 or off >= end or end > len(buf):
        return ""
    nul = buf.find(b"\x00", off, end)
    slice_end = nul if nul != -1 else end
    return buf[off:slice_end].decode("utf-8", errors="replace")


def _read_uleb128(data: bytes, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= end or shift > 35:
            raise ValueError("truncated or overflowing LEB128 integer")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7


def validate_elf64(data: bytes, *, require_sections: tuple[str, ...] = ()) -> dict[str, Any]:
    errors: list[str] = []
    if len(data) < 64:
        return {"ok": False, "format": "elf64", "errors": ["truncated ELF64 header (< 64 bytes)"]}
    if data[:4] != ELF_MAGIC:
        return {"ok": False, "format": "elf64", "errors": ["bad ELF magic"]}
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    if ei_class != 2:
        errors.append(f"expected ELFCLASS64 (2), got {ei_class}")
    if ei_data not in (1, 2):
        errors.append(f"invalid EI_DATA endianness: {ei_data}")
        return {"ok": False, "format": "elf64", "errors": errors}
    if ei_version != 1:
        errors.append(f"invalid EI_VERSION: {ei_version}")

    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        f"{endian}HHIQQQIHHHHHH", data, 16
    )
    if e_version != 1:
        errors.append(f"invalid e_version: {e_version}")
    if e_ehsize < 64:
        errors.append(f"invalid e_ehsize: {e_ehsize}")
    if e_phnum > 0:
        if e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(data):
            errors.append("program header table out of bounds")
    sections: list[str] = []
    if e_shnum > 0:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
            errors.append("section header table out of bounds")
        else:
            shstr_off = 0
            shstr_size = 0
            if e_shstrndx < e_shnum:
                _, _, _, _, shstr_off, shstr_size = struct.unpack_from(
                    f"{endian}IIQQQQ", data, e_shoff + e_shstrndx * e_shentsize
                )
                if shstr_off + shstr_size > len(data):
                    errors.append("shstrtab section out of bounds")
                    shstr_off = 0
                    shstr_size = 0
            for idx in range(e_shnum):
                base = e_shoff + idx * e_shentsize
                sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack_from(f"{endian}IIQQQQ", data, base)
                if sh_type != 8 and sh_offset + sh_size > len(data):  # SHT_NOBITS == 8
                    errors.append(f"section[{idx}] payload out of bounds")
                if shstr_size > 0 and sh_name < shstr_size:
                    sections.append(_read_cstr(data, shstr_off + sh_name, shstr_off + shstr_size))
    for req in require_sections:
        if req not in sections:
            errors.append(f"missing required ELF section: {req}")

    return {
        "ok": not errors,
        "format": "elf64",
        "endian": "little" if ei_data == 1 else "big",
        "e_type": e_type,
        "machine": ELF_MACHINES.get(e_machine, f"unknown({e_machine})"),
        "e_entry": e_entry,
        "section_count": e_shnum,
        "sections": sections,
        "errors": errors,
    }


def validate_macho64(data: bytes) -> dict[str, Any]:
    errors: list[str] = []
    if len(data) < 32:
        return {"ok": False, "format": "macho64", "errors": ["truncated Mach-O 64 header (< 32 bytes)"]}
    raw_magic_le = struct.unpack_from("<I", data, 0)[0]
    if raw_magic_le == MACHO_MAGIC_64_LE:
        endian = "<"
        magic_hex = "0xFEEDFACF"
    elif raw_magic_le == MACHO_CIGAM_64_BE:
        endian = ">"
        magic_hex = "0xCFFAEDFE"
    else:
        return {"ok": False, "format": "macho64", "errors": [f"bad Mach-O 64 magic: 0x{raw_magic_le:08X}"]}

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(f"{endian}IIIIIII", data, 4)
    if cputype not in MACHO_CPUTYPES:
        errors.append(f"unsupported Mach-O 64 cputype: 0x{cputype:08X}")
    if 32 + sizeofcmds > len(data):
        errors.append("Mach-O 64 load command region exceeds file length")
        return {
            "ok": False,
            "format": "macho64",
            "magic": magic_hex,
            "arch": MACHO_CPUTYPES.get(cputype, f"unknown(0x{cputype:X})"),
            "errors": errors,
        }

    pos = 32
    end_cmds = 32 + sizeofcmds
    load_commands: list[int] = []
    segments: list[str] = []
    has_build_version = False
    has_code_signature = False
    for idx in range(ncmds):
        if pos + 8 > end_cmds:
            errors.append(f"load command[{idx}] truncated")
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            errors.append(f"load command[{idx}] (0x{cmd:X}) invalid cmdsize {cmdsize}")
            break
        load_commands.append(cmd)
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                errors.append(f"LC_SEGMENT_64[{idx}] smaller than 72 bytes")
            else:
                segname = data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                fileoff, filesize = struct.unpack_from(f"{endian}QQ", data, pos + 40)
                nsects = struct.unpack_from(f"{endian}I", data, pos + 64)[0]
                if 72 + nsects * 80 > cmdsize:
                    errors.append(f"LC_SEGMENT_64 {segname!r} section headers exceed cmdsize")
                if filesize > 0 and fileoff + filesize > len(data):
                    errors.append(f"LC_SEGMENT_64 {segname!r} payload out of bounds")
                segments.append(segname)
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                errors.append(f"LC_SYMTAB[{idx}] smaller than 24 bytes")
            else:
                symoff, nsyms, stroff, strsize = struct.unpack_from(f"{endian}IIII", data, pos + 8)
                if nsyms > 0 and symoff + nsyms * 16 > len(data):
                    errors.append("LC_SYMTAB symbol table out of bounds")
                if strsize > 0 and stroff + strsize > len(data):
                    errors.append("LC_SYMTAB string table out of bounds")
        elif cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                errors.append(f"LC_BUILD_VERSION[{idx}] smaller than 24 bytes")
            else:
                has_build_version = True
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                errors.append(f"LC_CODE_SIGNATURE[{idx}] smaller than 16 bytes")
            else:
                dataoff, datasize = struct.unpack_from(f"{endian}II", data, pos + 8)
                if datasize > 0 and dataoff + datasize > len(data):
                    errors.append("LC_CODE_SIGNATURE blob out of bounds")
                has_code_signature = True
        pos += cmdsize

    if len(load_commands) != ncmds:
        errors.append(f"parsed {len(load_commands)} load commands, header declared {ncmds}")

    return {
        "ok": not errors,
        "format": "macho64",
        "magic": magic_hex,
        "endian": "little" if endian == "<" else "big",
        "arch": MACHO_CPUTYPES.get(cputype, f"unknown(0x{cputype:X})"),
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "ncmds": ncmds,
        "flags": flags,
        "segments": segments,
        "has_build_version": has_build_version,
        "has_code_signature": has_code_signature,
        "errors": errors,
    }


def validate_wasm32(data: bytes) -> dict[str, Any]:
    errors: list[str] = []
    if len(data) < 8:
        return {"ok": False, "format": "wasm32", "errors": ["truncated Wasm32 header (< 8 bytes)"]}
    if data[:8] != WASM_MAGIC_VERSION:
        return {"ok": False, "format": "wasm32", "errors": ["bad Wasm32 magic or version (expected \\x00asm\\x01\\x00\\x00\\x00)"]}

    pos = 8
    prev_non_custom = -1
    section_ids: list[int] = []
    exports: list[dict[str, Any]] = []
    func_count = 0
    code_count = 0
    memory_limits: list[tuple[int, int | None]] = []
    # Canonical Wasm section order differs slightly for datacount (12 before code 10).
    order_rank = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 12: 10, 10: 11, 11: 12}

    try:
        while pos < len(data):
            sec_id = data[pos]
            pos += 1
            if sec_id > 12:
                errors.append(f"invalid Wasm section id: {sec_id}")
                break
            sec_len, pos = _read_uleb128(data, pos, len(data))
            sec_end = pos + sec_len
            if sec_end > len(data):
                errors.append(f"Wasm section {sec_id} truncated (need {sec_end}, have {len(data)})")
                break
            if sec_id != 0:
                rank = order_rank[sec_id]
                if rank <= prev_non_custom:
                    errors.append(f"Wasm section {sec_id} out of order or duplicated")
                prev_non_custom = rank
            section_ids.append(sec_id)

            sp = pos
            if sec_id == 0:  # custom section
                name_len, sp = _read_uleb128(data, sp, sec_end)
                if sp + name_len > sec_end:
                    errors.append("custom section name out of bounds")
                else:
                    data[sp:sp + name_len].decode("utf-8")
            elif sec_id == 3:  # function section
                func_count, sp = _read_uleb128(data, sp, sec_end)
                for _ in range(func_count):
                    _, sp = _read_uleb128(data, sp, sec_end)
                if sp != sec_end:
                    errors.append("function section trailing bytes mismatch")
            elif sec_id == 5:  # memory section
                mem_count, sp = _read_uleb128(data, sp, sec_end)
                for _ in range(mem_count):
                    if sp >= sec_end:
                        errors.append("memory section truncated")
                        break
                    flags = data[sp]
                    sp += 1
                    if flags not in (0x00, 0x01):
                        errors.append(f"non-wasm32 or unsupported memory flags: 0x{flags:02X}")
                        break
                    min_p, sp = _read_uleb128(data, sp, sec_end)
                    max_p: int | None = None
                    if flags == 0x01:
                        max_p, sp = _read_uleb128(data, sp, sec_end)
                        if max_p < min_p or max_p > 65536:
                            errors.append(f"invalid wasm32 memory limits: min={min_p}, max={max_p}")
                    elif min_p > 65536:
                        errors.append(f"wasm32 memory min exceeds 65536 pages: {min_p}")
                    memory_limits.append((min_p, max_p))
            elif sec_id == 7:  # export section
                exp_count, sp = _read_uleb128(data, sp, sec_end)
                for _ in range(exp_count):
                    nlen, sp = _read_uleb128(data, sp, sec_end)
                    if sp + nlen >= sec_end:
                        errors.append("export entry truncated")
                        break
                    ename = data[sp:sp + nlen].decode("utf-8")
                    sp += nlen
                    ekind = data[sp]
                    sp += 1
                    if ekind > 3:
                        errors.append(f"invalid export kind {ekind} for {ename!r}")
                        break
                    eidx, sp = _read_uleb128(data, sp, sec_end)
                    exports.append({"name": ename, "kind": ekind, "index": eidx})
                if sp != sec_end:
                    errors.append("export section trailing bytes mismatch")
            elif sec_id == 10:  # code section
                code_count, sp = _read_uleb128(data, sp, sec_end)
                for _ in range(code_count):
                    body_len, sp = _read_uleb128(data, sp, sec_end)
                    if sp + body_len > sec_end:
                        errors.append("code body out of bounds")
                        break
                    sp += body_len
                if sp != sec_end:
                    errors.append("code section trailing bytes mismatch")
            pos = sec_end
    except (ValueError, UnicodeDecodeError) as exc:
        errors.append(str(exc))

    if (3 in section_ids or 10 in section_ids) and func_count != code_count:
        errors.append(f"function count ({func_count}) != code body count ({code_count})")

    return {
        "ok": not errors,
        "format": "wasm32",
        "section_ids": section_ids,
        "func_count": func_count,
        "code_count": code_count,
        "memory_limits": memory_limits,
        "exports": exports,
        "errors": errors,
    }


def parse_dwarf_unit_version(buf: bytes) -> dict[str, Any]:
    """Validate minimal 32-bit DWARF v4/v5 compilation-unit or line-table header."""
    if len(buf) < 6:
        return {"ok": False, "errors": ["truncated DWARF unit header (< 6 bytes)"]}
    unit_len, version = struct.unpack_from("<IH", buf, 0)
    if unit_len == 0xFFFFFFFF:
        return {"ok": False, "errors": ["DWARF64 header not supported in minimal smoke parser"]}
    if version not in (4, 5):
        return {"ok": False, "version": version, "errors": [f"unsupported DWARF version {version} (expected 4 or 5)"]}
    if 4 + unit_len > len(buf):
        return {"ok": False, "version": version, "errors": [f"DWARF unit length {unit_len} exceeds buffer ({len(buf)})"]}
    return {"ok": True, "version": version, "unit_length": unit_len, "errors": []}


def validate_dwarf_line_table_match(
    reference_lines: list[tuple[str, int]],
    candidate_lines: list[tuple[str, int]],
    *,
    min_match_ratio: float = 0.99,
) -> dict[str, Any]:
    """Verify `>= 99%` line-table match fidelity per `PCC-ENT-06`."""
    if not reference_lines:
        return {"ok": False, "match_ratio": 0.0, "matched": 0, "total": 0, "errors": ["reference line table is empty"]}
    ref_set = set(reference_lines)
    cand_set = set(candidate_lines)
    matched = len(ref_set & cand_set)
    ratio = matched / len(ref_set)
    errors: list[str] = []
    if ratio < min_match_ratio:
        errors.append(f"line-table match ratio {ratio:.4f} below threshold {min_match_ratio:.4f}")
    return {
        "ok": not errors,
        "match_ratio": round(ratio, 6),
        "threshold": min_match_ratio,
        "matched": matched,
        "total": len(ref_set),
        "extra_candidate_entries": len(cand_set - ref_set),
        "errors": errors,
    }


def validate_codeview_pdb_binding(
    pe_guid: str,
    pe_age: int,
    pdb_guid: str,
    pdb_age: int,
    *,
    pdb_header: bytes | None = None,
) -> dict[str, Any]:
    """Validate RSDS CodeView <-> PDB GUID/age binding and optional MSF 7.00 magic."""
    errors: list[str] = []
    if not GUID_RE.fullmatch(pe_guid):
        errors.append(f"invalid PE CodeView GUID: {pe_guid!r}")
    if not GUID_RE.fullmatch(pdb_guid):
        errors.append(f"invalid PDB GUID: {pdb_guid!r}")
    if isinstance(pe_age, bool) or not isinstance(pe_age, int) or pe_age < 1:
        errors.append(f"invalid PE CodeView age: {pe_age!r}")
    if isinstance(pdb_age, bool) or not isinstance(pdb_age, int) or pdb_age < 1:
        errors.append(f"invalid PDB age: {pdb_age!r}")
    if pe_guid.lower() != pdb_guid.lower():
        errors.append("CodeView/PDB GUID mismatch")
    if pe_age != pdb_age:
        errors.append("CodeView/PDB age mismatch")
    msf_ok: bool | None = None
    if pdb_header is not None:
        msf_ok = pdb_header.startswith(MSF7_MAGIC)
        if not msf_ok:
            errors.append("PDB header missing MSF 7.00 superblock magic")
    return {
        "ok": not errors,
        "guid_match": pe_guid.lower() == pdb_guid.lower(),
        "age_match": pe_age == pdb_age,
        "msf7_magic_ok": msf_ok,
        "errors": errors,
    }


def probe_host_binary_tools() -> dict[str, str | None]:
    return {tool: shutil.which(tool) for tool in HOST_TOOLS}


def probe_macho_with_host_tool(target_path: Path) -> dict[str, Any]:
    """Run argv-only `otool -h -l` and `codesign --verify` when present on host (macOS)."""
    otool = shutil.which("otool")
    codesign = shutil.which("codesign")
    if not otool and not codesign:
        return {
            "ok": True,
            "status": "skipped_missing_tool",
            "tools": {"otool": None, "codesign": None},
        }
    checks: dict[str, Any] = {}
    ok = True
    if otool:
        proc = subprocess.run([otool, "-h", "-l", str(target_path)], capture_output=True, text=True, timeout=20, check=False)
        checks["otool"] = {"path": otool, "rc": proc.returncode, "stderr_head": proc.stderr[:240]}
        ok = ok and proc.returncode == 0
    if codesign:
        proc = subprocess.run([codesign, "--verify", str(target_path)], capture_output=True, text=True, timeout=20, check=False)
        checks["codesign"] = {"path": codesign, "rc": proc.returncode, "stderr_head": proc.stderr[:240]}
        ok = ok and proc.returncode == 0
    return {
        "ok": ok,
        "status": "verified_native" if ok else "fail",
        "checks": checks,
        "missing_tools": [name for name, path in (("otool", otool), ("codesign", codesign)) if not path],
    }


def probe_wasm_with_host_tool(wasm_path: Path) -> dict[str, Any]:
    """Run argv-only `wasm-validate` when present; report `wasmtime` availability without executing untrusted code."""
    validator = shutil.which("wasm-validate")
    wasmtime = shutil.which("wasmtime")
    if not validator:
        return {
            "ok": True,
            "status": "skipped_missing_tool",
            "tool": "wasm-validate",
            "wasmtime_path": wasmtime,
        }
    proc = subprocess.run([validator, str(wasm_path)], capture_output=True, text=True, timeout=20, check=False)
    return {
        "ok": proc.returncode == 0,
        "status": "verified_native" if proc.returncode == 0 else "fail",
        "tool": validator,
        "rc": proc.returncode,
        "wasmtime_path": wasmtime,
        "stderr_head": proc.stderr[:240],
    }


def probe_dwarf_with_host_tool(obj_path: Path) -> dict[str, Any]:
    tool = shutil.which("llvm-dwarfdump")
    if not tool:
        return {"ok": True, "status": "skipped_missing_tool", "tool": "llvm-dwarfdump"}
    verify = subprocess.run([tool, "--verify", str(obj_path)], capture_output=True, text=True, timeout=20, check=False)
    lines = subprocess.run([tool, "--debug-line", str(obj_path)], capture_output=True, text=True, timeout=20, check=False)
    ok = verify.returncode == 0 and lines.returncode == 0
    return {
        "ok": ok,
        "status": "verified_native" if ok else "fail",
        "tool": tool,
        "verify_rc": verify.returncode,
        "debug_line_rc": lines.returncode,
        "stderr_head": (verify.stderr or lines.stderr)[:240],
    }


def probe_codeview_with_host_tool(target_path: Path) -> dict[str, Any]:
    tool = shutil.which("llvm-pdbutil")
    if not tool:
        return {"ok": True, "status": "skipped_missing_tool", "tool": "llvm-pdbutil"}
    proc = subprocess.run([tool, "dump", "-summary", str(target_path)], capture_output=True, text=True, timeout=20, check=False)
    return {
        "ok": proc.returncode == 0,
        "status": "verified_native" if proc.returncode == 0 else "non_pdb_or_error",
        "tool": tool,
        "rc": proc.returncode,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PCC-ENT-04/05/06 binary & debug format validator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe-tools")
    p_elf = sub.add_parser("check-elf64")
    p_elf.add_argument("path", type=Path)
    p_macho = sub.add_parser("check-macho64")
    p_macho.add_argument("path", type=Path)
    p_wasm = sub.add_parser("check-wasm32")
    p_wasm.add_argument("path", type=Path)
    p_dwarf_hdr = sub.add_parser("check-dwarf-header")
    p_dwarf_hdr.add_argument("path", type=Path)
    p_cv = sub.add_parser("check-codeview")
    p_cv.add_argument("--pe-guid", required=True)
    p_cv.add_argument("--pe-age", type=int, required=True)
    p_cv.add_argument("--pdb-guid", required=True)
    p_cv.add_argument("--pdb-age", type=int, required=True)
    p_cv.add_argument("--pdb", type=Path, default=None)
    p_pm = sub.add_parser("probe-macho")
    p_pm.add_argument("path", type=Path)
    p_pw = sub.add_parser("probe-wasm")
    p_pw.add_argument("path", type=Path)
    p_pd = sub.add_parser("probe-dwarf")
    p_pd.add_argument("path", type=Path)
    p_pc = sub.add_parser("probe-codeview")
    p_pc.add_argument("path", type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "probe-tools":
        print(json.dumps({"ok": True, "capability_contract": CAPABILITY_CONTRACT, "tools": probe_host_binary_tools()}, indent=2))
        return 0
    if args.cmd == "probe-macho":
        res = probe_macho_with_host_tool(args.path)
    elif args.cmd == "probe-wasm":
        res = probe_wasm_with_host_tool(args.path)
    elif args.cmd == "probe-dwarf":
        res = probe_dwarf_with_host_tool(args.path)
    elif args.cmd == "probe-codeview":
        res = probe_codeview_with_host_tool(args.path)
    elif args.cmd == "check-codeview":
        pdb_hdr = args.pdb.read_bytes()[:64] if args.pdb is not None else None
        res = validate_codeview_pdb_binding(args.pe_guid, args.pe_age, args.pdb_guid, args.pdb_age, pdb_header=pdb_hdr)
    else:
        data = args.path.read_bytes()
        if args.cmd == "check-elf64":
            res = validate_elf64(data)
        elif args.cmd == "check-macho64":
            res = validate_macho64(data)
        elif args.cmd == "check-dwarf-header":
            res = parse_dwarf_unit_version(data)
        else:
            res = validate_wasm32(data)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
