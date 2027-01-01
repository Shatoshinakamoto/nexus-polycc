#!/usr/bin/env python3
"""NXH-OSS-02: Multi-language plugin SDK scaffold & offline `llms.txt` emitter (stdlib only).

Generates deterministic starter module scaffolds declaring explicit
`needs`/`fails`/`provide` capability contracts for:
  - rust
  - go
  - python
  - typescript
  - c23 (C ABI kernel plugin lane; always marked `owner_deferred_alr: true`)

Security & hygiene invariants:
  - Zero external dependencies; zero subprocess calls; zero network egress.
  - Pure in-memory emission by default (`emit_plugin_scaffold`).
  - Explicit `--out` writes enforce `os.lstat` symlink/reparse refusal (`CWE-59`)
    and resolved-root containment (`CWE-22`).
  - Auto-emits validated `< 2 KiB` offline `llms.txt` sheets with zero upstream
    trademark leaks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

CAPABILITY_CONTRACT: dict[str, list[str]] = {
    "needs": [],
    "fails": [
        "unsupported_language",
        "invalid_module_name",
        "invalid_capability_token",
        "llms_txt_oversize",
        "brand_leak",
        "path_traversal",
        "symlink_refused",
    ],
    "provide": [
        "plugin_sdk.scaffold.v1",
        "plugin_sdk.llms_txt.v1",
    ],
}

SUPPORTED_LANGUAGES: tuple[str, ...] = ("rust", "go", "python", "typescript", "c23")
MAX_LLMS_TXT_BYTES = 2048
MAX_CAPABILITY_ITEMS = 16
MAX_DESCRIPTION_LEN = 160
SCHEMA_VERSION = "nexus.polycc.plugin_sdk_scaffold.v1"

_MODULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}\Z")
_CAP_TOKEN_RE = re.compile(r"^[a-z][a-z0-9._:-]{0,63}\Z")
_BARE_DRIVE_RE = re.compile(r"^[A-Za-z]:\Z")
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_BRAND_LOWER = "f" + "tlc"


def _contains_brand(text: str) -> bool:
    return _BRAND_LOWER in text.lower()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _normalize_path(raw: str | Path) -> Path:
    text = str(raw)
    if _BARE_DRIVE_RE.fullmatch(text):
        text = text + "\\"
    return Path(text)


def _lstat_is_symlink_or_reparse(path: str | Path) -> bool:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return reparse_tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT)


def _validate_language(language: Any) -> str:
    if not isinstance(language, str):
        raise ValueError("language must be a string")
    lang = language.strip().lower()
    if lang not in SUPPORTED_LANGUAGES:
        raise ValueError(f"unsupported language {language!r}; expected one of {SUPPORTED_LANGUAGES}")
    return lang


def _validate_module_name(module_name: Any) -> str:
    if not isinstance(module_name, str):
        raise ValueError("module_name must be a string")
    if "\x00" in module_name or "\n" in module_name or "\r" in module_name:
        raise ValueError("module_name contains forbidden control character")
    if not _MODULE_NAME_RE.fullmatch(module_name):
        raise ValueError("module_name must match ^[a-z][a-z0-9_]{0,47}$")
    if _contains_brand(module_name):
        raise ValueError("module_name violates trademark hygiene guard")
    return module_name


def _validate_capabilities(
    raw: Any,
    *,
    field: str,
    default: tuple[str, ...],
) -> list[str]:
    if raw is None:
        return list(default)
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{field} must be a list or tuple of strings")
    if len(raw) > MAX_CAPABILITY_ITEMS:
        raise ValueError(f"{field} exceeds max {MAX_CAPABILITY_ITEMS} entries")
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field} entries must be strings")
        if ".." in item or not _CAP_TOKEN_RE.fullmatch(item):
            raise ValueError(f"invalid {field} capability token: {item!r}")
        if _contains_brand(item):
            raise ValueError(f"{field} token violates trademark hygiene guard: {item!r}")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _validate_description(description: Any) -> str:
    if description is None:
        return ""
    if not isinstance(description, str):
        raise ValueError("description must be a string")
    if len(description) > MAX_DESCRIPTION_LEN:
        raise ValueError(f"description exceeds {MAX_DESCRIPTION_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in description):
        raise ValueError("description contains forbidden control character")
    if _contains_brand(description):
        raise ValueError("description violates trademark hygiene guard")
    return description.strip()


def validate_llms_txt(text: Any) -> list[str]:
    """Validate an offline plugin `llms.txt` capability sheet."""
    errs: list[str] = []
    if not isinstance(text, str) or not text.strip():
        return ["llms.txt must be a non-empty string"]
    if "\x00" in text:
        errs.append("llms.txt contains NUL byte")
    size = len(text.encode("utf-8"))
    if size >= MAX_LLMS_TXT_BYTES:
        errs.append(f"llms.txt exceeds {MAX_LLMS_TXT_BYTES} bytes ({size})")
    for marker in ("needs=", "fails=", "provide="):
        if marker not in text:
            errs.append(f"llms.txt missing required marker {marker!r}")
    if _contains_brand(text):
        errs.append("llms.txt violates trademark hygiene guard")
    return errs


def render_plugin_llms_txt(
    language: str,
    module_name: str,
    *,
    needs: list[str],
    fails: list[str],
    provide: list[str],
    owner_deferred_alr: bool,
    description: str = "",
) -> str:
    """Render a validated `< 2 KiB` offline `llms.txt` sheet for a plugin scaffold."""
    abi_lane = "c-abi-kernel-plugin" if language == "c23" else "userspace-plugin"
    summary = description or f"Starter {language} plugin module for nexus-polycc."
    lines = [
        f"# {module_name} (nexus-polycc offline plugin contract)",
        "",
        f"Language: {language}",
        f"ABI-Lane: {abi_lane}",
        f"Summary: {summary}",
        "default_enabled: false",
        f"owner_deferred_alr: {'true' if owner_deferred_alr else 'false'}",
        "",
        "## Capability Contract",
        f"- needs=[{','.join(needs)}]",
        f"- fails=[{','.join(fails)}]",
        f"- provide=[{','.join(provide)}]",
        "",
        "## Safety Rules",
        "- Deny-by-default: request only declared capabilities.",
        "- Offline-first: zero hidden network egress or shell execution (CCR-6).",
        "- Keep release verification separate from experimental dev-check profiles.",
    ]
    if owner_deferred_alr:
        lines.append("- C ABI kernel plugin lane is gated by owner_deferred_alr: true (human review required).")
    text = "\n".join(lines) + "\n"
    errs = validate_llms_txt(text)
    if errs:
        raise ValueError("generated llms.txt failed validation: " + "; ".join(errs))
    return text


def _build_contract_json(
    lang: str,
    name: str,
    contract: dict[str, list[str]],
    *,
    owner_deferred_alr: bool,
    description: str,
) -> str:
    doc = {
        "schema": "nexus.polycc.plugin_contract.v1",
        "project": "nexus-polycc",
        "module_name": name,
        "language": lang,
        "abi_lane": "c-abi-kernel-plugin" if lang == "c23" else "userspace-plugin",
        "default_enabled": False,
        "owner_deferred_alr": owner_deferred_alr,
        "description": description or f"Starter {lang} plugin module for nexus-polycc.",
        "capability_contract": contract,
        "needs": contract["needs"],
        "fails": contract["fails"],
        "provide": contract["provide"],
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def _rust_files(name: str, contract: dict[str, list[str]]) -> dict[str, str]:
    needs_lits = ", ".join(json.dumps(x) for x in contract["needs"])
    fails_lits = ", ".join(json.dumps(x) for x in contract["fails"])
    prov_lits = ", ".join(json.dumps(x) for x in contract["provide"])
    cargo_toml = (
        "[package]\n"
        f'name = "{name}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
        'license = "MIT OR Apache-2.0"\n'
        "\n"
        "[lib]\n"
        'crate-type = ["rlib"]\n'
    )
    lib_rs = (
        "#![forbid(unsafe_code)]\n"
        "\n"
        f"pub const CONTRACT_NEEDS: &[&str] = &[{needs_lits}];\n"
        f"pub const CONTRACT_FAILS: &[&str] = &[{fails_lits}];\n"
        f"pub const CONTRACT_PROVIDE: &[&str] = &[{prov_lits}];\n"
        "pub const DEFAULT_ENABLED: bool = false;\n"
        "pub const OWNER_DEFERRED_ALR: bool = false;\n"
        "\n"
        "pub fn execute(input: &str) -> Result<&'static str, &'static str> {\n"
        "    if input.is_empty() {\n"
        '        return Err("invalid_input");\n'
        "    }\n"
        '    Ok("ok")\n'
        "}\n"
    )
    return {"Cargo.toml": cargo_toml, "src/lib.rs": lib_rs}


def _go_files(name: str, contract: dict[str, list[str]]) -> dict[str, str]:
    pkg = name.replace("_", "")
    needs_lits = ", ".join(json.dumps(x) for x in contract["needs"])
    fails_lits = ", ".join(json.dumps(x) for x in contract["fails"])
    prov_lits = ", ".join(json.dumps(x) for x in contract["provide"])
    go_mod = (
        f"module nexus.local/plugins/{name}\n"
        "\n"
        "go 1.22\n"
    )
    go_src = (
        f"package {pkg}\n"
        "\n"
        'import "errors"\n'
        "\n"
        f"var ContractNeeds = []string{{{needs_lits}}}\n"
        f"var ContractFails = []string{{{fails_lits}}}\n"
        f"var ContractProvide = []string{{{prov_lits}}}\n"
        "\n"
        "const DefaultEnabled = false\n"
        "const OwnerDeferredALR = false\n"
        "\n"
        "func Execute(input string) (string, error) {\n"
        '    if input == "" {\n'
        '        return "", errors.New("invalid_input")\n'
        "    }\n"
        '    return "ok", nil\n'
        "}\n"
    )
    return {"go.mod": go_mod, f"{name}.go": go_src}


def _python_files(name: str, contract: dict[str, list[str]]) -> dict[str, str]:
    contract_repr = json.dumps(contract, indent=4)
    py_src = (
        '"""Starter nexus-polycc plugin module (stdlib only)."""\n'
        "from __future__ import annotations\n"
        "\n"
        "from typing import Any\n"
        "\n"
        "DEFAULT_ENABLED = False\n"
        "OWNER_DEFERRED_ALR = False\n"
        f"CAPABILITY_CONTRACT: dict[str, list[str]] = {contract_repr}\n"
        "\n"
        "\n"
        "def execute(payload: dict[str, Any]) -> dict[str, Any]:\n"
        "    if not isinstance(payload, dict):\n"
        '        raise ValueError("invalid_input")\n'
        '    return {"ok": True, "module": ' + json.dumps(name) + "}\n"
    )
    return {f"{name}.py": py_src}


def _typescript_files(name: str, contract: dict[str, list[str]]) -> dict[str, str]:
    pkg_json = json.dumps(
        {
            "name": f"@nexus-local/{name.replace('_', '-')}",
            "version": "0.1.0",
            "private": True,
            "type": "module",
            "license": "MIT OR Apache-2.0",
        },
        indent=2,
    ) + "\n"
    needs_lits = ", ".join(json.dumps(x) for x in contract["needs"])
    fails_lits = ", ".join(json.dumps(x) for x in contract["fails"])
    prov_lits = ", ".join(json.dumps(x) for x in contract["provide"])
    ts_src = (
        "export const DEFAULT_ENABLED = false;\n"
        "export const OWNER_DEFERRED_ALR = false;\n"
        "\n"
        "export const CAPABILITY_CONTRACT = {\n"
        f"  needs: [{needs_lits}] as const,\n"
        f"  fails: [{fails_lits}] as const,\n"
        f"  provide: [{prov_lits}] as const,\n"
        "} as const;\n"
        "\n"
        "export function execute(input: string): { ok: true; module: string } {\n"
        "  if (input.length === 0) {\n"
        '    throw new Error("invalid_input");\n'
        "  }\n"
        f'  return {{ ok: true, module: {json.dumps(name)} }};\n'
        "}\n"
    )
    return {"package.json": pkg_json, f"src/{name}.ts": ts_src}


def _c23_files(name: str, contract: dict[str, list[str]]) -> dict[str, str]:
    guard = f"NEXUS_PLUGIN_{name.upper()}_H"
    needs_csv = json.dumps(",".join(contract["needs"]))
    fails_csv = json.dumps(",".join(contract["fails"]))
    prov_csv = json.dumps(",".join(contract["provide"]))
    header = (
        f"#ifndef {guard}\n"
        f"#define {guard}\n"
        "\n"
        "/* C ABI kernel plugin lane — owner_deferred_alr: true */\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "\n"
        "#define NEXUS_PLUGIN_DEFAULT_ENABLED 0\n"
        "#define NEXUS_PLUGIN_OWNER_DEFERRED_ALR 1\n"
        f"#define NEXUS_PLUGIN_CONTRACT_NEEDS {needs_csv}\n"
        f"#define NEXUS_PLUGIN_CONTRACT_FAILS {fails_csv}\n"
        f"#define NEXUS_PLUGIN_CONTRACT_PROVIDE {prov_csv}\n"
        "\n"
        "struct nexus_plugin_result {\n"
        "    int32_t status;\n"
        "    uint8_t owner_deferred_alr;\n"
        "};\n"
        "\n"
        f"int32_t {name}_owner_deferred_alr(void);\n"
        f"struct nexus_plugin_result {name}_execute(const uint8_t *buf, size_t len);\n"
        "\n"
        f"#endif /* {guard} */\n"
    )
    source = (
        f'#include "{name}.h"\n'
        "\n"
        "/* C ABI kernel plugin lane — owner_deferred_alr: true */\n"
        f"int32_t {name}_owner_deferred_alr(void) {{\n"
        "    return NEXUS_PLUGIN_OWNER_DEFERRED_ALR;\n"
        "}\n"
        "\n"
        f"struct nexus_plugin_result {name}_execute(const uint8_t *buf, size_t len) {{\n"
        "    struct nexus_plugin_result res = {0, NEXUS_PLUGIN_OWNER_DEFERRED_ALR};\n"
        "    if (buf == nullptr || len == 0) {\n"
        "        res.status = -1;\n"
        "        return res;\n"
        "    }\n"
        "    return res;\n"
        "}\n"
    )
    return {f"include/{name}.h": header, f"src/{name}.c": source}


def emit_plugin_scaffold(
    language: str,
    module_name: str,
    *,
    needs: list[str] | tuple[str, ...] | None = None,
    fails: list[str] | tuple[str, ...] | None = None,
    provide: list[str] | tuple[str, ...] | None = None,
    description: str = "",
) -> dict[str, Any]:
    """Emit an in-memory multi-language plugin SDK scaffold and `< 2 KiB` `llms.txt`."""
    lang = _validate_language(language)
    name = _validate_module_name(module_name)
    desc = _validate_description(description)

    contract = {
        "needs": _validate_capabilities(needs, field="needs", default=()),
        "fails": _validate_capabilities(fails, field="fails", default=("invalid_input",)),
        "provide": _validate_capabilities(provide, field="provide", default=(f"plugin.{name}",)),
    }
    owner_deferred_alr = lang == "c23"

    if lang == "rust":
        files = _rust_files(name, contract)
    elif lang == "go":
        files = _go_files(name, contract)
    elif lang == "python":
        files = _python_files(name, contract)
    elif lang == "typescript":
        files = _typescript_files(name, contract)
    else:
        files = _c23_files(name, contract)

    llms_txt = render_plugin_llms_txt(
        lang,
        name,
        needs=contract["needs"],
        fails=contract["fails"],
        provide=contract["provide"],
        owner_deferred_alr=owner_deferred_alr,
        description=desc,
    )
    files["plugin.contract.json"] = _build_contract_json(
        lang,
        name,
        contract,
        owner_deferred_alr=owner_deferred_alr,
        description=desc,
    )
    files["llms.txt"] = llms_txt

    sorted_files = dict(sorted(files.items()))
    digest = hashlib.sha256(_canonical_json_bytes(sorted_files)).hexdigest()

    return {
        "schema": SCHEMA_VERSION,
        "project": "nexus-polycc",
        "language": lang,
        "module_name": name,
        "abi_lane": "c-abi-kernel-plugin" if owner_deferred_alr else "userspace-plugin",
        "default_enabled": False,
        "owner_deferred_alr": owner_deferred_alr,
        "capability_contract": contract,
        "files": sorted_files,
        "llms_txt": llms_txt,
        "llms_txt_bytes": len(llms_txt.encode("utf-8")),
        "sha256": digest,
    }


def write_plugin_scaffold(scaffold: dict[str, Any], out_dir: str | Path) -> list[str]:
    """Write a previously emitted scaffold to `out_dir` with CWE-22/CWE-59 guards."""
    if not isinstance(scaffold, dict) or scaffold.get("schema") != SCHEMA_VERSION:
        raise ValueError("invalid plugin scaffold payload")
    files = scaffold.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("scaffold files must be a non-empty mapping")

    target = _normalize_path(out_dir)
    if target.exists() and _lstat_is_symlink_or_reparse(target):
        raise ValueError(f"refusing symlink out_dir: {out_dir} (CWE-59)")
    target.mkdir(parents=True, exist_ok=True)
    if _lstat_is_symlink_or_reparse(target):
        raise ValueError(f"refusing symlink out_dir: {out_dir} (CWE-59)")
    root = target.resolve()

    written: list[str] = []
    for rel, content in sorted(files.items()):
        if not isinstance(rel, str) or not isinstance(content, str):
            raise ValueError("scaffold file entry must map str -> str")
        norm_rel = rel.replace("\\", "/")
        parts = norm_rel.split("/")
        if norm_rel.startswith("/") or ":" in norm_rel or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"unsafe relative path in scaffold: {rel!r} (CWE-22)")
        cur = root
        for part in parts[:-1]:
            cur = cur / part
            if cur.exists() and _lstat_is_symlink_or_reparse(cur):
                raise ValueError(f"refusing symlink subdirectory: {cur} (CWE-59)")
            cur.mkdir(exist_ok=True)
        dest = cur / parts[-1]
        if dest.exists() and _lstat_is_symlink_or_reparse(dest):
            raise ValueError(f"refusing symlink destination: {dest} (CWE-59)")
        if not dest.resolve().is_relative_to(root):
            raise ValueError(f"path escapes out_dir: {rel!r} (CWE-22)")
        dest.write_text(content, encoding="utf-8", newline="\n")
        written.append(norm_rel)
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Emit multi-language plugin SDK scaffold + <2 KiB llms.txt")
    ap.add_argument("--language", required=True, choices=SUPPORTED_LANGUAGES)
    ap.add_argument("--name", required=True, help="Snake_case module name")
    ap.add_argument("--needs", action="append", default=None)
    ap.add_argument("--fails", action="append", default=None)
    ap.add_argument("--provide", action="append", default=None)
    ap.add_argument("--description", default="")
    ap.add_argument("--out", type=Path, default=None, help="Optional directory to materialize scaffold files")
    args = ap.parse_args(argv)
    scaffold = emit_plugin_scaffold(
        args.language,
        args.name,
        needs=args.needs,
        fails=args.fails,
        provide=args.provide,
        description=args.description,
    )
    if args.out is not None:
        written = write_plugin_scaffold(scaffold, args.out)
        print(json.dumps({
            "ok": True,
            "language": scaffold["language"],
            "module_name": scaffold["module_name"],
            "owner_deferred_alr": scaffold["owner_deferred_alr"],
            "llms_txt_bytes": scaffold["llms_txt_bytes"],
            "written": written,
            "sha256": scaffold["sha256"],
        }, indent=2))
    else:
        print(json.dumps(scaffold, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
