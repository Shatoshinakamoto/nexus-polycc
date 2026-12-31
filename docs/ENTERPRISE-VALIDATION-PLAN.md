# `nexus-polycc` — Enterprise & Production Validation Plan

> **Trademark & Attribution Notice:** `nexus-polycc` is a public fork of `rysana-os/ftlc` (**MIT License with runtime exception**, Copyright (c) 2026 Rysana, Inc.). That upstream product name and logo are trademarks of Rysana, Inc.; this modified fork is named **`nexus-polycc`** in direct compliance with Rysana's trademark policy. No affiliation or endorsement is implied, and **`nexus-polycc` must never emit the upstream trademarked name as its own brand.**

> **Honest Status Summary (`2026-12-31`):** All **34** declarative compiler profiles across the 3 profile registries pass automated `v0.1` schema, Dual-Compiler Hard Rule, trademark brand-leak, and deterministic fuzzing audits (`tools/polycc_profiles/enterprise_audit.py`). **0 of 34 profiles are `production-certified` today.** Real-project differential replay, ABI/debug parity verification, offline SARIF JSON Schema validation, SLSA L3 provenance generation, and corpus-scale `<250 ms` warm-check benchmarking remain `planned`.

---

## 1. Dual-Compiler Hard Rule (Non-Negotiable Safety Gate)

1. **Dev-check isolation:** Every experimental or fast-check profile (`experimental: true`) MUST:
   - Set `default_enabled: false` (never opted in silently).
   - Remain `dev_check_only: true` (must NOT claim the `"production"` role; Phase 4 and Phase 5 explicitly set `"dev_check_only": true`, while Phase 1 experimental entries enforce it via `roles: ["dev-check"]`, `experimental: true`, `default_enabled: false` — explicit `"dev_check_only": true` backfill for Phase 1 is tracked as `v0.2` hardening).
   - Declare a non-empty `production_fallback_id` referencing a **non-experimental** (`experimental: false`, `"production" in roles`) profile in the unified 34-profile registry.
2. **Release builds:** Release artifacts, signed binaries, and attested SLSA L3 outputs MUST be compiled and linked exclusively by mature production host compilers (`gcc-production`, `clang-production`, `msvc-production`, `rustc-production`, `go-production`, `dotnet-production`, `javac-production`, `node-ts-check`, `python-production`), never by an experimental fast-check backend.
3. **Capability contracts:** Every profile and driver module MUST declare non-empty `needs`, `fails`, and `provide` arrays.
4. **No shell execution:** Driver and audit tooling construct structured `argv` lists only (`shell=False` / zero shell invocation).

---

## 2. Full 34-Profile Compiler Matrix

Counts verified by `tools/polycc_profiles/enterprise_audit.py`:
- `profiles/compiler-profiles-v1.json`: **16 profiles** (9 production fallback, 7 experimental dev-check-only)
- `profiles/os-gpu-profiles-v1.json`: **8 profiles** (0 production, 8 experimental dev-check-only)
- `profiles/legacy-hdl-profiles-v1.json`: **10 profiles** (0 production, 10 experimental dev-check-only)
- **Total: 34 unique profiles** (9 production fallback, 25 experimental dev-check-only, 0 duplicate IDs)

### 2.1 Phase 1 — Core & Fast-Check Profiles (`profiles/compiler-profiles-v1.json`, 16)

| Profile ID | Family | Roles | Experimental | `default_enabled` | `dev_check_only` | `production_fallback_id` | Object Formats | Debug Formats | Maturity |
|---|---|---|---|---|---|---|---|---|---|
| `gcc-production` | `gcc` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `elf32`, `elf64`, `pe-coff` | `dwarf4`, `dwarf5` | `v0.1` tested (schema) |
| `clang-production` | `clang` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `elf32`, `elf64`, `pe-coff`, `mach-o`, `wasm32` | `dwarf4`, `dwarf5`, `pdb` | `v0.1` tested (schema) |
| `msvc-production` | `msvc` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `pe-coff` | `pdb`, `codeview` | `v0.1` tested (schema) |
| `polycc-fastcheck-c` | `nexus-polycc` | `dev-check` | `true` | `false` | `true` (implied¹) | `clang-production` | `none-check-only` | `sarif-2.1.0`, `json` | `v0.1` tested (schema) |
| `rustc-production` | `rustc` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `elf64`, `pe-coff`, `mach-o`, `wasm32`, `rlib` | `dwarf5`, `pdb` | `v0.1` tested (schema) |
| `go-production` | `go` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `elf64`, `pe-coff`, `mach-o`, `wasm32` | `dwarf5` | `v0.1` tested (schema) |
| `dotnet-production` | `dotnet` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `pe-coff`, `cil-dll`, `nupkg` | `portable-pdb` | `v0.1` tested (schema) |
| `javac-production` | `jvm` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `jvm-class`, `jar` | `jvm-line-table` | `v0.1` tested (schema) |
| `node-ts-check` | `js-ts` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `esm-js`, `cjs-js` | `source-map-v3` | `v0.1` tested (schema) |
| `python-production` | `python` | `production`, `dev-check` | `false` | `true` | `false` (implied) | `null` | `pyc`, `whl` | `bytecode-lines` | `v0.1` tested (schema) |
| `zig-dev` | `zig` | `dev-check` | `true` | `false` | `true` (implied¹) | `clang-production` | `elf64`, `pe-coff`, `mach-o`, `wasm32` | `dwarf5`, `pdb` | `v0.1` tested (schema) |
| `qbe-fast-ir` | `qbe` | `dev-check` | `true` | `false` | `true` (implied¹) | `gcc-production` | `asm-x86_64`, `asm-arm64`, `asm-riscv64` | `none` | `v0.1` tested (schema) |
| `cranelift-fast-ir` | `cranelift` | `dev-check` | `true` | `false` | `true` (implied¹) | `rustc-production` | `elf64`, `pe-coff`, `mach-o` | `dwarf5` | `v0.1` tested (schema) |
| `nvcc-gpu-dev` | `cuda` | `dev-check` | `true` | `false` | `true` (implied¹) | `clang-production` | `ptx`, `cubin`, `fatbin` | `dwarf4` | `v0.1` tested (schema) |
| `verilator-hdl-dev` | `hdl` | `dev-check` | `true` | `false` | `true` (implied¹) | `gcc-production` | `cpp-sim` | `vcd`, `fst` | `v0.1` tested (schema) |
| `bloodv2-bv2ir` | `bloodv2` | `dev-check` | `true` | `false` | `true` (implied¹) | `rustc-production` | `bv2-ir-v1`, `polyglot-source` | `sarif-2.1.0` | `v0.1` tested (bridge + schema) |

¹ *Phase 1 experimental profiles enforce dev-check-only semantics via `experimental: true`, `default_enabled: false`, and `roles: ["dev-check"]` without an explicit JSON `"dev_check_only": true` field. Adding the explicit boolean key is scheduled for `v0.2` schema tightening.*

### 2.2 Phase 4 — OS, Shader, GPU, HDL & Formal Profiles (`profiles/os-gpu-profiles-v1.json`, 8)

| Profile ID | Family | Roles | Experimental | `default_enabled` | `dev_check_only` | `production_fallback_id` | Object Formats | Debug Formats | Maturity |
|---|---|---|---|---|---|---|---|---|---|
| `os-kernel-freestanding` | `os-kernel` | `dev-check` | `true` | `false` | `true` | `clang-production` | `elf64`, `flat-bin` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `ue5-hlsl-shader` | `hlsl` | `dev-check` | `true` | `false` | `true` | `clang-production` | `dxil`, `spirv` | `sarif-2.1.0`, `json` | `v0.1` tested (schema) |
| `godot-gdscript` | `gdscript` | `dev-check` | `true` | `false` | `true` | `dotnet-production` | `gd-bytecode` | `sarif-2.1.0`, `json` | `v0.1` tested (schema) |
| `webgpu-wgsl` | `wgsl` | `dev-check` | `true` | `false` | `true` | `rustc-production` | `wgsl-ir`, `spirv` | `sarif-2.1.0`, `json` | `v0.1` tested (schema) |
| `rocm-hip-tilelang` | `rocm-hip` | `dev-check` | `true` | `false` | `true` | `clang-production` | `hsaco`, `amdgcn` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `cuda-nvcc-ptx` | `cuda` | `dev-check` | `true` | `false` | `true` | `clang-production` | `ptx`, `cubin` | `dwarf4`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `asic-verilator-sv` | `systemverilog` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `cpp-sim` | `sarif-2.1.0`, `vcd`, `fst` | `v0.1` tested (schema) |
| `formal-compcert-c` | `compcert` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `elf64`, `asm-formal` | `dwarf4`, `sarif-2.1.0` | `v0.1` tested (schema) |

### 2.3 Phase 5 — Legacy, HPC, Ada/SPARK, HDL, Embedded, ASM, WASM & APE Profiles (`profiles/legacy-hdl-profiles-v1.json`, 10)

| Profile ID | Family | Roles | Experimental | `default_enabled` | `dev_check_only` | `production_fallback_id` | Object Formats | Debug Formats | Maturity |
|---|---|---|---|---|---|---|---|---|---|
| `gfortran-hpc` | `fortran` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `elf64`, `pe-coff`, `mach-o` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `gnucobol-legacy` | `cobol` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `c-transpile`, `elf64` | `dwarf4`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `gnat-ada-spark` | `ada` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `elf64`, `ali` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `fpc-pascal` | `pascal` | `dev-check` | `true` | `false` | `true` | `clang-production` | `elf64`, `pe-coff`, `ppu` | `dwarf4`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `ghdl-vhdl` | `vhdl` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `ghdl-cf`, `vhdl-ast` | `vcd`, `ghw`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `iverilog-sim` | `verilog` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `vvp-bytecode` | `vcd`, `lxt2`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `sdcc-embedded` | `embedded-c` | `dev-check` | `true` | `false` | `true` | `clang-production` | `ihx`, `rel` | `cdb`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `nasm-x86_64` | `asm` | `dev-check` | `true` | `false` | `true` | `clang-production` | `elf64`, `win64`, `flat-bin` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `wasm-emscripten` | `wasm` | `dev-check` | `true` | `false` | `true` | `clang-production` | `wasm32`, `js-glue` | `dwarf5`, `source-map-v3`, `sarif-2.1.0` | `v0.1` tested (schema) |
| `cosmocc-ape` | `cosmopolitan` | `dev-check` | `true` | `false` | `true` | `gcc-production` | `ape-fatbin`, `elf64` | `dwarf5`, `sarif-2.1.0` | `v0.1` tested (schema) |

---

## 3. Enterprise Validation Pillars & Acceptance Gates

### 3.1 Real-Project `compile_commands.json` Differential Replay (`planned`)

Replay pinned, checksummed snapshots of real-world C/systems codebases inside hermetic sandboxes (`CCR-6`), feeding identical `compile_commands.json` graphs to both `nexus-polycc` (dev-check) and each entry's `production_fallback_id`:

| Corpus | Primary Slice | Key Compiler Stressors | Target Fallback(s) | Gate |
|---|---|---|---|---|
| **SQLite** | Amalgamation (`sqlite3.c`) + shell | Large single TU, heavy macro expansion, `-DSQLITE_THREADSAFE`, strict C aliasing | `clang-production`, `gcc-production`, `msvc-production` | 0 false negatives on hard errors; diagnostic line delta ≤ 1 |
| **curl** | `lib/` core + TLS/socket headers | Conditional POSIX/Win32 headers, `-I` include ordering, feature-test macros | `clang-production`, `gcc-production`, `msvc-production` | 0 false negatives; clean `compile_commands.json` ingestion with 0 unsafe-token errors |
| **zlib** | Complete library + tests | Classic C89/C99 portability, function-pointer tables, SIMD/asm stubs | `gcc-production`, `clang-production`, `msvc-production` | 100% pass/fail parity with fallback compiler |
| **Linux kernel Kbuild freestanding slice** | Selected freestanding headers + `arch/x86`/`kernel/` self-contained TUs | `-ffreestanding -nostdlib -fno-stack-protector`, inline asm, `__attribute__` extensions, linker sections | `gcc-production`, `clang-production` (`os-kernel-freestanding` dev-check) | Explicit unsupported-extension SARIF diagnostic where not yet implemented; 0 silent miscompiles |

### 3.2 ABI & Object-Format Parity Checks (`planned`)

Applies to profiles emitting linkable or executable object formats (dev-check-only backends emitting `none-check-only`, `bv2-ir-v1`, shader/GPU IR, or HDL ASTs are excluded from binary release parity until a production backend exists):

| Format | ABI & Structural Checks | Verification Tooling | Gate |
|---|---|---|---|
| **ELF (`elf32` / `elf64`)** | System V ABI calling convention, struct padding/alignment, symbol visibility (`STB_GLOBAL`/`STB_LOCAL`), relocations, `.text`/`.rodata`/`.bss` alignment, PIE/RELRO/NX flags | `llvm-readelf`, `readelf`, `llvm-objdump`, `abidiff` | Zero ABI struct/signature mismatches vs `production_fallback_id` |
| **PE/COFF (`Win32` / `Win64`)** | Microsoft x64 ABI (shadow space, unwind `.pdata`/`.xdata`), import/export tables, DLL thunks, subsystem headers, CFG/ASLR flags | `dumpbin` / `llvm-readobj --coff-*` | Zero ABI or export-table mismatches vs `msvc-production` / `clang-production` |
| **Mach-O (`arm64` / `x86_64`)** | Apple AAPCS64/SysV ABI, `LC_BUILD_VERSION`, load commands, rpath/install_name, ad-hoc code-signature slot alignment | `otool`, `llvm-objdump --macho`, `codesign --verify` | Zero load-command or ABI mismatches vs `clang-production` |
| **Wasm (`wasm32`)** | MVP + declared proposals, linear memory imports/exports, WASI previewABI signatures, indirect call table types | `wasm-validate`, `wasm-objdump`, `wasmtime` / `node` | 100% `wasm-validate` pass + behavioral stdout/exit-code parity |

### 3.3 DWARF / PDB Debug Fidelity (`planned`)

| Format | Required Checks | Verification Tooling | Gate |
|---|---|---|---|
| **DWARF v4 / v5** | DIE tree integrity, `.debug_line` mapping accuracy (breakpoints map to exact source line/col), parameter/local variable locations, inline frames | `llvm-dwarfdump --verify`, `gdb`/`lldb` scripted trace | Zero verifier errors; ≥99% line-table match against production fallback |
| **CodeView / PDB / Portable PDB** | GUID/age match between PE/DLL and PDB, public/private symbol lookup, source-link URIs | `llvm-pdbutil`, `cdb`/`windbg` scripted check | Exact PE/PDB binding and line lookup parity |
| **Source Maps / HDL Waves / SARIF** | `source-map-v3` JSON validity (`mappings`, `sources`), `vcd`/`fst`/`ghw`/`lxt2` header integrity, `sarif-2.1.0` physicalLocation URI normalization | Schema validators & smoke parsers | 100% structural validity |

### 3.4 SARIF 2.1.0 Schema Validation (`v0.1` structural / `planned` JSON Schema)

- Every diagnostic emitter (`polycc_driver.normalize_sarif`, `bv2_bridge.check_bv2_ir_in_process`, future frontend adapters) MUST produce:
  - `version: "2.1.0"`
  - `$schema: "https://json.schemastore.org/sarif-2.1.0.json"`
  - `runs[].tool.driver.{name, version, rules}` where `name` is `"nexus-polycc"` (never the upstream trademarked name)
  - `runs[].results[].{ruleId, level, message.text, locations[].physicalLocation.{artifactLocation.uri, region.startLine}}` with normalized `/` URI separators
- **Remaining `planned` gate:** Pin the official `sarif-2.1.0.json` schema offline in CI and validate 100% of emitted diagnostic reports (zero network calls during test execution).

### 3.5 SLSA L3 Provenance (`planned`)

For release artifacts built by non-experimental production profiles (`gcc-production`, `clang-production`, `msvc-production`, `rustc-production`, `go-production`, `dotnet-production`, `javac-production`, `node-ts-check`, `python-production`):
- **Level 3 requirements:** Ephemeral isolated builders, scripted non-parameterized build definitions, non-falsifiable builder identity, signed `in-toto` Statement v1 with **SLSA Provenance v1.0** predicate (`buildDefinition`, `runDetails.builder.id`, `resolvedDependencies` with SHA-256 digests).
- **Reproducibility check:** Cold rebuild vs warm rebuild outputs compared by SHA-256 digest (measuring cold and warm timings separately).
- **Hard exclusion:** Experimental / dev-check-only outputs MUST NOT receive release provenance attestations.

### 3.6 Deterministic Fuzzing of Untrusted Flags & Paths (`v0.1` automated / `planned` continuous)

`tools/polycc_profiles/enterprise_audit.py` runs **160 deterministic seeded adversarial cases** (`seed=20261231`) against `ingest_compile_commands`, asserting **100% rejection via `ValueError`** (zero slipped tokens, zero unexpected crashes) plus benign positive controls (ensuring non-traversal filenames like `src/a..b.c` still pass):

- **`CWE-22` (Path Traversal):** `../`, `..\`, nested `src/../../etc/passwd`, `-I../include`, `-o../../out`, trailing `/..`, mixed separator escapes in both `arguments` and `file`.
- **`CWE-78` (OS Command Injection):** `;`, `|`, `||`, `&&`, `&`, backticks, `$(...)`, `${...}`, `\n`, `\r`, `\x00`, redirects (`>`, `<`), quotes, `@responsefile`, glob/history chars (`*`, `?`, `~`, `!`), and adversarial `"command"` strings (including unclosed quotes).
- **`CWE-400` (Resource Exhaustion / Degenerate Input):** empty `argv`, empty string tokens, whitespace/control-char bombs, deeply nested traversal paths, non-string tokens, missing `arguments`/`command`, and a pure linear-time regex probe (`8192`-byte valid-charset token) verifying `SAFE_FLAG_RE` has no catastrophic backtracking (ReDoS).

> **Honest `v0.1` Audit Findings (fixed & `v0.2` Hardening Backlog):**
> 1. **Fixed during `v0.1` fuzz audit (`CWE-22` attached-flag bypass):** Deterministic fuzzing caught 10/160 cases slipping past `_is_safe_token` when `..` was attached to a flag or separator without a leading `/` (e.g., `-I../include`, `-o..\pwn.o`, `prefix/-I../include`). Fixed in `tools/polycc_profiles/polycc_driver.py` via `TRAVERSAL_RE` covering flag prefixes, `=`, `:`, `/`, and `\`, with regression tests in `test_polycc_driver.py`.
> 2. **`directory` field validation (`v0.2`):** `polycc_driver.ingest_compile_commands` validates `argv` tokens and `file`, but currently forwards `entry.get("directory", "")` unchecked. Add `_is_safe_token` / root-containment validation in `v0.2`.
> 3. **Explicit `CWE-400` bounds (`v0.2`):** `ingest_compile_commands` has no explicit upper bound yet on valid-charset token length (e.g., 4,096 chars), `argv` length (e.g., 512 tokens), or total `compile_commands.json` entry count. Add configurable hard caps in `v0.2`.
> 4. **Explicit Phase 1 `dev_check_only` key (`v0.2`):** Backfill `"dev_check_only": true` on the 7 experimental profiles in `profiles/compiler-profiles-v1.json` so all 25 experimental profiles use identical JSON shape.
> 5. **Unified loader in `polycc_driver.py` (`v0.2`):** `polycc_driver.load_profiles()` currently loads only `compiler-profiles-v1.json` (16 profiles); `enterprise_audit.py` loads and cross-validates all 3 files (34 profiles). Unify in `v0.2` with a `--all-profiles` flag.

### 3.7 Rysana Trademark Brand-Leak Scanner (`v0.1` automated)

- Automated case-insensitive scanner inspects `schema`, `project`, `dual_compiler_rule`, every profile's metadata (`id`, `family`, `roles`, `production_fallback_id`, `binary_names`, `flag_map`, `object_formats`, `debug_formats`, `needs`, `fails`, `provide`), and serialized outputs of `normalize_sarif`, `ingest_compile_commands`, and `check_bv2_ir_in_process` (`release_mode=False` and `True`).
- Verifies negative guard: passing the upstream trademarked string as `tool_name` to `normalize_sarif` raises `ValueError`.
- Permitted upstream attribution remains strictly confined to `trademark_notice`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `CREDITS.md`, `CITATIONS.md`, and migration history docs.

### 3.8 Warm-Check SLA Target (`<250 ms`) & Idle Resource Budget (`CCR-1`, `CCR-5`)

- **SLA target (corpus benchmark `planned`):** Warm incremental single-TU check `<250 ms` p95 (measured separately from cold startup + header cache build).
- **Measured `v0.1` baseline:** `enterprise_audit.py` measures in-process `bv2_bridge.check_bv2_ir_in_process` warm latency only (`scope: "in_process_bv2_ir_only"`), NOT full C/C++ whole-program parsing.
- **Desktop safety (`CCR-1`, `CCR-5`):** Zero background daemons holding idle CPU/RAM and zero foreground window focus interruptions.

---

## 4. Honest Maturity Summary

| Maturity Tier | Count | Definition | Current Profiles |
|---|---|---|---|
| **`planned`** | — (gates) | Real-project differential replay, ABI/object parity, DWARF/PDB verification, offline SARIF JSON Schema check, SLSA L3 provenance, corpus `<250 ms` SLA benchmark, continuous fuzzing | All 34 profiles await these gates |
| **`v0.1` tested** | **34** (9 production fallback + 25 experimental dev-check-only) | Declarative JSON schema, unique IDs across all 3 files, non-empty `needs`/`fails`/`provide`, Dual-Compiler Hard Rule, trademark brand-leak scan, and 160-case deterministic fuzzing pass in CI-ready unittest + CLI (`enterprise_audit.py`) | All 34 profiles (`bloodv2-bv2ir` also covers in-process `BV2-IR v1` bridge tests) |
| **`production-certified`** | **0** | Passed differential replay, ABI/object parity, debug fidelity, SARIF schema validation, SLSA L3 provenance, security fuzz gate, and cold/warm SLA benchmark | **None (0 / 34)** |

> **Never claim any profile is `production-certified` until every gate in Section 5 is signed off with reproducible evidence.**

---

## 5. Promotion Gate Checklist (`v0.1` -> `production-certified`)

A profile may be promoted to `production-certified` only when ALL items below are green and archived with commit SHA + tool versions:

- [ ] Dual-Compiler Hard Rule respected (if experimental, passes parity before any role/default change requires explicit human review).
- [ ] Zero brand-leak findings across profile metadata, CLI stdout, and SARIF output.
- [ ] Real-project `compile_commands.json` differential replay passes (SQLite, curl, zlib, and Kbuild freestanding slice where applicable).
- [ ] ABI & object-format parity verified (`ELF`, `PE/COFF`, `Mach-O`, and/or `Wasm` as declared in `object_formats`).
- [ ] Debug fidelity verified (`DWARF v4/v5`, `PDB`, `source-map-v3`, or wave formats as declared in `debug_formats`).
- [ ] Emitted diagnostics validate cleanly against pinned offline SARIF 2.1.0 JSON Schema.
- [ ] SLSA L3 provenance attested and verified on reproducible cold/warm release builds (production compilers only).
- [ ] `v0.2` hardening items resolved (`directory` validation, `CWE-400` length/count caps, explicit `dev_check_only` keys) + 100% deterministic & continuous fuzzing pass.
- [ ] Cold and warm timings measured separately; warm check p95 `<250 ms` on reference corpus within `CCR-5` idle budgets.

---

## 6. Running the Automated Enterprise Auditor

```powershell
# Run automated 34-profile audit + brand-leak scan + 160-case seeded fuzzing (exits 0 on pass)
python tools\polycc_profiles\enterprise_audit.py

# Run full unittest suite across driver, BV2 bridge, and enterprise auditor
python -m unittest discover -s tools\polycc_profiles -v
```

`enterprise_audit.py` capability contract:
- `needs`: `["fs.read"]`
- `fails`: `["schema_violation", "duplicate_profile_id", "empty_capability_contract", "dual_compiler_violation", "brand_leak", "fuzz_escape"]`
- `provide`: `["audit.profiles.34", "audit.brand_leak", "audit.fuzz.compile_commands", "audit.summary.json"]`
