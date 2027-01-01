#!/usr/bin/env python3
"""Unit tests for PCC-ENT-04/05/06 (binary_and_debug_gates.py)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from binary_and_debug_gates import (
    CAPABILITY_CONTRACT,
    LC_BUILD_VERSION,
    LC_CODE_SIGNATURE,
    LC_SEGMENT_64,
    LC_SYMTAB,
    MSF7_MAGIC,
    WASM_MAGIC_VERSION,
    main as cli_main,
    parse_dwarf_unit_version,
    probe_codeview_with_host_tool,
    probe_dwarf_with_host_tool,
    probe_host_binary_tools,
    probe_macho_with_host_tool,
    probe_wasm_with_host_tool,
    validate_codeview_pdb_binding,
    validate_dwarf_line_table_match,
    validate_elf64,
    validate_macho64,
    validate_wasm32,
)


def _encode_uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_minimal_elf64() -> bytes:
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    shoff = 64 + len(shstrtab)
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 2, 1, 1  # ELF64, LE, EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 2)
    sh_null = bytes(64)
    sh_text = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0, 64, 0, 0, 0, 16, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, 64, len(shstrtab), 0, 0, 1, 0)
    return bytes(hdr) + shstrtab + sh_null + sh_text + sh_str


def _build_minimal_macho64(endian: str = "<", cputype: int = 0x0100000C) -> bytes:
    magic = 0xFEEDFACF
    seg = bytearray(72)
    struct.pack_into(f"{endian}II", seg, 0, LC_SEGMENT_64, 72)
    seg[8:14] = b"__TEXT"
    bv = struct.pack(f"{endian}IIIIII", LC_BUILD_VERSION, 24, 1, 0x000E0000, 0x000E0000, 0)
    sym = struct.pack(f"{endian}IIIIII", LC_SYMTAB, 24, 0, 0, 0, 0)
    sig = struct.pack(f"{endian}IIII", LC_CODE_SIGNATURE, 16, 0, 0)
    cmds = bytes(seg) + bv + sym + sig
    hdr = struct.pack(f"{endian}IIIIIIII", magic, cputype, 0, 2, 4, len(cmds), 0, 0)
    return hdr + cmds


def _build_minimal_wasm32() -> bytes:
    def sec(sid: int, payload: bytes) -> bytes:
        return bytes([sid]) + _encode_uleb(len(payload)) + payload

    # Type section: 1 func () -> ()
    s_type = sec(1, b"\x01\x60\x00\x00")
    # Function section: 1 func of type 0
    s_func = sec(3, b"\x01\x00")
    # Memory section: 1 memory, flags=0x01, min=1, max=4
    s_mem = sec(5, b"\x01\x01\x01\x04")
    # Export section: export "main" -> func 0
    name = b"main"
    s_exp = sec(7, b"\x01" + _encode_uleb(len(name)) + name + b"\x00\x00")
    # Code section: 1 body (0 locals, end)
    body = b"\x00\x0b"
    s_code = sec(10, b"\x01" + _encode_uleb(len(body)) + body)
    # Custom section
    cname = b"producers"
    s_cust = sec(0, _encode_uleb(len(cname)) + cname + b"nexus")
    return WASM_MAGIC_VERSION + s_type + s_func + s_mem + s_exp + s_code + s_cust


class TestBinaryAndDebugGates(unittest.TestCase):
    def test_capability_contract_and_tool_probe(self) -> None:
        for key in ("needs", "fails", "provide"):
            self.assertTrue(CAPABILITY_CONTRACT[key])
        tools = probe_host_binary_tools()
        self.assertIn("llvm-dwarfdump", tools)
        self.assertIn("wasm-validate", tools)

    def test_elf64_valid_and_negative(self) -> None:
        elf = _build_minimal_elf64()
        res = validate_elf64(elf, require_sections=(".text", ".shstrtab"))
        self.assertTrue(res["ok"], f"ELF64 failed: {res}")
        self.assertEqual(res["machine"], "x86_64")
        self.assertFalse(validate_elf64(b"\x7fELF\x02")["ok"])
        self.assertFalse(validate_elf64(b"NOPE" + bytes(64))["ok"])
        self.assertFalse(validate_elf64(elf, require_sections=(".missing",))["ok"])

    def test_macho64_le_and_be_and_negative(self) -> None:
        le_res = validate_macho64(_build_minimal_macho64("<", 0x0100000C))
        self.assertTrue(le_res["ok"], f"Mach-O LE failed: {le_res}")
        self.assertEqual(le_res["magic"], "0xFEEDFACF")
        self.assertEqual(le_res["arch"], "arm64")
        self.assertTrue(le_res["has_build_version"])
        self.assertTrue(le_res["has_code_signature"])

        be_res = validate_macho64(_build_minimal_macho64(">", 0x01000007))
        self.assertTrue(be_res["ok"], f"Mach-O BE failed: {be_res}")
        self.assertEqual(be_res["magic"], "0xCFFAEDFE")
        self.assertEqual(be_res["arch"], "x86_64")

        self.assertFalse(validate_macho64(bytes(16))["ok"])
        self.assertFalse(validate_macho64(struct.pack("<I", 0xDEADBEEF) + bytes(28))["ok"])
        # Truncated sizeofcmds
        bad = bytearray(_build_minimal_macho64("<", 0x0100000C))
        struct.pack_into("<I", bad, 20, 9999)
        self.assertFalse(validate_macho64(bytes(bad))["ok"])

    def test_wasm32_valid_and_negative(self) -> None:
        wasm = _build_minimal_wasm32()
        res = validate_wasm32(wasm)
        self.assertTrue(res["ok"], f"Wasm32 failed: {res}")
        self.assertEqual(res["func_count"], 1)
        self.assertEqual(res["code_count"], 1)
        self.assertEqual(res["exports"][0]["name"], "main")
        self.assertEqual(res["memory_limits"], [(1, 4)])

        self.assertFalse(validate_wasm32(b"\x00asm\x02\x00\x00\x00")["ok"])
        # Func/code mismatch
        mismatch = WASM_MAGIC_VERSION + bytes([3, 2, 1, 0])
        self.assertFalse(validate_wasm32(mismatch)["ok"])
        # Out-of-order sections
        ooo = WASM_MAGIC_VERSION + bytes([7, 1, 0, 1, 1, 0])
        self.assertFalse(validate_wasm32(ooo)["ok"])

    def test_dwarf_and_codeview_gates(self) -> None:
        d4 = struct.pack("<IH", 10, 4) + bytes(8)
        d5 = struct.pack("<IH", 10, 5) + bytes(8)
        d3 = struct.pack("<IH", 10, 3) + bytes(8)
        self.assertTrue(parse_dwarf_unit_version(d4)["ok"])
        self.assertTrue(parse_dwarf_unit_version(d5)["ok"])
        self.assertFalse(parse_dwarf_unit_version(d3)["ok"])

        ref = [(f"src/a.c", i) for i in range(1, 101)]
        self.assertTrue(validate_dwarf_line_table_match(ref, ref[:99])["ok"])
        self.assertFalse(validate_dwarf_line_table_match(ref, ref[:98])["ok"])

        guid = "12345678-1234-1234-1234-1234567890AB"
        self.assertTrue(validate_codeview_pdb_binding(guid, 2, guid.lower(), 2, pdb_header=MSF7_MAGIC + b"\x00" * 16)["ok"])
        self.assertFalse(validate_codeview_pdb_binding(guid, 2, guid, 3)["ok"])
        self.assertFalse(validate_codeview_pdb_binding(guid, 2, guid, 2, pdb_header=b"NOT_PDB")["ok"])

        # Host-tool DWARF probe if clang/gcc and llvm-dwarfdump are installed.
        cc = shutil.which("clang") or shutil.which("gcc")
        if cc and shutil.which("llvm-dwarfdump"):
            with tempfile.TemporaryDirectory(prefix="polycc_dwarf_") as tmp:
                src = Path(tmp) / "dbg.c"
                obj = Path(tmp) / "dbg.o"
                src.write_text("int dbg_fn(int x) { return x + 1; }\n", encoding="utf-8")
                c_res = subprocess.run([cc, "-g", "-gdwarf-5", "-c", str(src), "-o", str(obj)], capture_output=True, text=True, check=False)
                if c_res.returncode == 0:
                    probe = probe_dwarf_with_host_tool(obj)
                    self.assertIn(probe["status"], ("verified_native", "skipped_missing_tool"))
                    # On Windows PE/COFF GCC/Clang may emit DWARF sections that pass or skip cleanly.
                    self.assertIsInstance(probe["verify_rc"], int)

    def test_host_tool_probes_skip_gracefully_and_cli_subcommands(self) -> None:
        with tempfile.TemporaryDirectory(prefix="polycc_bin_cli_") as tmp:
            tdir = Path(tmp)
            macho_p = tdir / "a.macho"
            wasm_p = tdir / "a.wasm"
            dwarf_p = tdir / "a.dwarf"
            pdb_p = tdir / "a.pdb"
            macho_p.write_bytes(_build_minimal_macho64("<", 0x0100000C))
            wasm_p.write_bytes(_build_minimal_wasm32())
            dwarf_p.write_bytes(struct.pack("<IH", 10, 5) + bytes(8))
            pdb_p.write_bytes(MSF7_MAGIC + bytes(32))

            with mock.patch("binary_and_debug_gates.shutil.which", return_value=None):
                self.assertEqual(probe_macho_with_host_tool(macho_p)["status"], "skipped_missing_tool")
                self.assertEqual(probe_wasm_with_host_tool(wasm_p)["status"], "skipped_missing_tool")
                self.assertEqual(probe_codeview_with_host_tool(pdb_p)["status"], "skipped_missing_tool")
                self.assertEqual(probe_dwarf_with_host_tool(dwarf_p)["status"], "skipped_missing_tool")

            fake_ok = subprocess.CompletedProcess(args=["tool"], returncode=0, stdout="", stderr="")
            with mock.patch("binary_and_debug_gates.shutil.which", side_effect=lambda name: f"/bin/{name}"), \
                    mock.patch("binary_and_debug_gates.subprocess.run", return_value=fake_ok):
                m_res = probe_macho_with_host_tool(macho_p)
                self.assertTrue(m_res["ok"])
                self.assertEqual(m_res["status"], "verified_native")
                w_res = probe_wasm_with_host_tool(wasm_p)
                self.assertTrue(w_res["ok"])
                self.assertEqual(w_res["status"], "verified_native")

            guid = "12345678-1234-1234-1234-1234567890AB"
            for argv in (
                ["probe-tools"],
                ["check-macho64", str(macho_p)],
                ["check-wasm32", str(wasm_p)],
                ["check-dwarf-header", str(dwarf_p)],
                ["check-codeview", "--pe-guid", guid, "--pe-age", "1", "--pdb-guid", guid, "--pdb-age", "1", "--pdb", str(pdb_p)],
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(argv)
                self.assertEqual(rc, 0, msg=f"{argv}: {buf.getvalue()}")
                self.assertTrue(json.loads(buf.getvalue())["ok"], msg=argv)


if __name__ == "__main__":
    unittest.main()
