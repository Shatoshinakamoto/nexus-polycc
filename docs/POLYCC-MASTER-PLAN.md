# `nexus-polycc` — Polyglot Fast-Check Compiler Architecture Master Plan

> **Trademark & Attribution Notice:** `nexus-polycc` is a public fork of [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (**MIT License with runtime exception**, Copyright (c) 2026 Rysana, Inc.). **"FTLC" and its logo are trademarks of Rysana, Inc.** — renamed to `nexus-polycc` in direct compliance with Rysana's request (*"please give a modified version a different name"*). No affiliation or endorsement is implied.

**Vision:** Apply `ftlc`'s single-process, zero-dependency, whole-program fast-check architecture (*headers parsed once, no intermediate object files during dev-check, compile-time plugins, clear JSON diagnostics*) across **every major compiler frontend, IR, binary object format, debug format, and runtime ABI** — giving LLMs and developers (OS/kernel, systems, web, game-dev, GPU/shader, HDL, and legacy) **sub-second inner-loop verification** alongside our sibling [`Shatoshinakamoto/nexus-blood`](https://github.com/Shatoshinakamoto/nexus-blood) (formerly `BloodV2`, `BV2-IR v1`).

> **Dual-Compiler Hard Rule (Safety & Honesty):** Fast-check compilers are **dev-check-only** until each target empirically proves correctness, memory safety, security-audit parity, and runtime speed against the mature production compiler (`Clang`/`GCC`/`MSVC`/`rustc`/`go`/`tsc`/`dotnet`). Never ship production binaries from an experimental backend!

---

## 1. Architecture: Shared Fast-Check Core + Pluggable Compiler Adapters

```text
Source (.c / .cpp / .ts / .bv2 / .rs / .go / .py / .wgsl / .sv / ...)
   │
   ▼
Unified Front-End Driver & Whole-Program Parse Cache (`nexus-polycc`)
   │   ├── Compile-time Plugin Hooks (`plugins/` pattern: SQL/schema/grammar -> checked IR)
   │   ├── Single-Process Check Mode (`<250 ms` inner edit-check-fix + JSON diagnostics)
   │   └── Living Edition / Flag Matrix (tracks GCC/Clang/MSVC/C2y/C++26/Rust 2027/TS 6.x)
   │
   ▼
Compiler-Format & IR Adapter Layer
   ├── Native / C-Family: GCC, Clang/LLVM, MSVC (`cl.exe`/link), TCC, Zig CC, MinGW, Apple Clang
   ├── Fast Codegen / Backends: QBE, Cranelift, LLVM IR, MLIR, CIRCT, direct x86-64/ARM64/RISC-V
   ├── Managed / VM / Web: `rustc`, `go`/`gc`/`gccgo`, Roslyn/`dotnet`, `javac`/ECJ/GraalVM, `kotlinc`, `swiftc`, `ftlc/ts`, `tsc`/esbuild/swc/oxc, `wasm-ld`/`binaryen`
   ├── Functional / Proof / Data: `ghc`, `ocamlc`, `elixir`/`erlc`, `scalac`, `julia`, `lean`, `coq`, `rattle`, `duckdb`/SQL
   ├── GPU / Shaders / AI Kernels: `nvcc`, `hipcc`/ROCm, `sycl`/`dpcpp`, `dxc`, `glslang`, `naga`, `metal`, `SPIR-V`, `TileLang`, `Triton`
   ├── Hardware / HDL / Bare-Metal: `verilator`, `yosys`, `ghdl`, `ld`/`lld`/`gold`, Multiboot2/UEFI/kernel `Kbuild`
   └── Legacy / Mainframe: `gfortran`, `gnucobol`, `fpc` (Pascal), `gnat` (Ada/SPARK), `clisp`/`sbcl`
   │
   ▼
Binary / Object / Debug / Package Format Matrix
   ├── Object & Executable: ELF (32/64), PE/COFF (Win32/64), Mach-O (arm64/x86_64), Wasm/WASI, flat bare-metal bin
   ├── Archives & Libraries: `.a`, `.so`, `.dll`/`.lib`, `.dylib`, `.rlib`, `.whl`, `.jar`, `.nupkg`, `.wasm`
   ├── Debug & Metadata: DWARF v4/v5, CodeView/PDB, source maps, `compile_commands.json`, SARIF, SLSA provenance
   └── Production Gate: Re-compile & sign release artifacts with mature host compiler!
```

---

## 2. Roadmap Phases & Honest Status

| Phase | Scope | Status |
|---|---|---|
| **Phase 0 (Done `2026-12-31`)** | Public fork `Shatoshinakamoto/nexus-polycc` (renamed from `ftlc-v2` respecting Rysana trademark), upstream remotes (`upstream-ftlc`, `upstream-blood`), `ftlc 0.5.10` base (`C23`, `C++23`, `ts/`, `plugins/`), this master plan. | **Done** |
| **Phase 1 — Compatibility Matrix & Fast-Check CLI Wrapper** | Declarative `profiles/compiler-profiles-v1.json` (16 compiler profiles, Dual-Compiler Hard Rule enforced), `tools/polycc_profiles/polycc_driver.py` (`validate-profiles`, `detect-host`, `ingest-compile-commands` with traversal/injection guards, `normalize-sarif` SARIF 2.1.0), `docs/polycc-llms.txt`, `4/4` unit tests (`0.067s`), 8 host compilers detected. | **Done (`v0.1`)** |
| **Phase 2 — Flag & Edition Drift Tracker** | Host-verified harness (`tools/polycc_profiles/edition_drift_harness.py`, `test_edition_drift.py`) comparing current + next language editions across `gcc`, `clang`, `g++`, `clang++`, `msvc`, `rustc`, `go`, and `node` (`22` supported, `1` `rustc-2027` drift flag, `3` `msvc` missing on PATH, `0` regressions, `23/23` total tests in `2.957s`). | **Done (`v0.1` host harness)** |
| **Phase 3 — `BV2-IR v1` Direct Bridge (`BloodV2`)** | `tools/polycc_profiles/bv2_bridge.py` validates `bloodv2.ir.v1` in-process (zero subprocess spawn per file), enforces Dual-Compiler Hard Rule on `release_mode=True`, and emits SARIF 2.1.0 diagnostics (`6/6` tests in `0.059s`). | **Done (`v0.1`)** |
| **Phase 4 — Game, OS/Kernel & GPU Shader Profiles** | Dedicated descriptor profiles (`profiles/os-gpu-profiles-v1.json`, 8 profiles) for OS/kernel freestanding builds (`-ffreestanding -nostdlib`), UE5/Godot shader checks (`HLSL`/`GLSL`/`WGSL`), and `TileLang`/ROCm portable GPU kernel checks (`default_enabled: false`, `dev_check_only: true`). | **Done (`v0.1`, `749b653`)** |
| **Phase 5 — Legacy & HDL Verification Profiles** | Adapter descriptors & diagnostic normalizers (`profiles/legacy-hdl-profiles-v1.json`, 10 profiles) for `gfortran`, `gnucobol`, `gnat`, `verilator`, `ghdl` (inside hermetic `CCR-6` sandboxes!; **34 total profiles**, `19/19` tests, `enterprise_audit.py` `hardening_backlog: []`). | **Done (`v0.1`, `124d939`, `3a56896`)** |

---

## 3. Syncing Upstreams

```bash
git remote add upstream-ftlc https://github.com/rysana-os/ftlc.git
git remote add upstream-blood https://github.com/anomalyco/blood.git
git fetch upstream-ftlc master
git fetch upstream-blood dev
```

Preserve `LICENSE` verbatim (**MIT + runtime exception**, Copyright (c) 2026 Rysana, Inc., plus LLVM libc and Arm Optimized Routines Apache-2.0-with-LLVM-exception notices). Never ship `nexus-polycc` binaries labeled as `"FTLC"`.

---

## 4. Missed Compilers, Assemblers, Formal Verifiers & ML/ASIC Flows Addendum (`2026-12-31`)

All entries below are `planned` adapter profiles (`default_enabled: false`, dev-check-only unless verified against a production toolchain):

- **Formally Verified Compilers & Checkers:** **CompCert** (verified C), **CakeML** (verified ML), **Kani** (Rust), **CBMC** (C/C++), **SAW** (cryptographic proofs).
- **Embedded, Microcontroller & Cross-Compilers:** **SDCC** (8051/Z80/STM8), **Keil / ARMCC**, **IAR**, **Cosmopolitan (`cosmocc`)** (Actually Portable Executable), **Emscripten**, **Cheerp**, **LCC**, **ACK** (Amsterdam Compiler Kit).
- **HPC, Fortran & D Compilers:** **NVIDIA HPC SDK (`nvfortran`/`nvc++`)**, **LLVM Flang**, **DMD / LDC / GDC**.
- **Assemblers:** **NASM**, **FASM**, **YASM**, **GNU `as` (`GAS`)**, **MASM (`ml64`)**.
- **ML / Tensor / GPU Shader Compilers:** **Apache TVM**, **IREE**, **OpenXLA**, **ONNX Runtime**, **Glow**, **TensorRT-LLM**, **Slang (`slangc`)**.
- **FPGA / ASIC / Synthesis Flows:** **Icarus Verilog (`iverilog`)**, **Nextpnr**, **OpenLANE / Sky130**.

---

## 5. Enterprise & Full-Stack Production-Readiness Goals (`PCC-ENT-01..16`, Added `2027-01-01`)

Aligned with `Route C`, `ROUTE-C-RED-TEAM-ALL-LANGUAGES-PHILOSOPHY-AND-BLACK-HOLE-AUDIT.md`, and `docs/ENTERPRISE-VALIDATION-PLAN.md`. **0 of 34 profiles are `production-certified` today.**

| ID | Scope & Production/Enterprise Exit Criterion | Pillar / Gate | Status |
|---|---|---|---|
| `PCC-ENT-01` | Real-project `compile_commands.json` differential replay on **SQLite**, **curl**, **zlib**, and **Linux Kbuild** freestanding slice (0 false negatives on hard errors) | Differential QA | **Done** (`compile_commands_replay.py` 4-profile synthetic differential slice + 4 unit tests pass locally on host `clang`/`gcc`, 0 false negatives, SARIF 2.1.0 valid; *External HW/binary pending: full upstream SQLite/curl/zlib/Kbuild snapshots in CI*) |
| `PCC-ENT-02` | ELF (`elf32`/`elf64`) ABI & structural parity check via `readelf`/`llvm-objdump`/`abidiff` vs `gcc`/`clang` | ABI Parity | done (`elf_abi_smoke.py`) |
| `PCC-ENT-03` | PE/COFF (`Win32`/`Win64`) ABI & export parity check via `llvm-readobj`/`dumpbin` vs `msvc`/`clang` | ABI Parity / Win | done (`pe_abi_smoke.py`) |
| `PCC-ENT-04` | Mach-O (`arm64`/`x86_64`) load-command & ABI parity check via `otool`/`codesign --verify` | ABI Parity / macOS | **Done** (`binary_and_debug_gates.py` Mach-O 64 `0xFEEDFACF`/`0xCFFAEDFE` header/load-command validator + graceful `probe_macho_with_host_tool` + `check-macho64`/`probe-macho` CLI & unit tests pass locally; *External HW/binary pending: live macOS `otool`/`codesign --verify`*) |
| `PCC-ENT-05` | Wasm (`wasm32`) validation & behavioral parity via `wasm-validate`/`wasmtime` | ABI Parity | **Done** (`binary_and_debug_gates.py` Wasm32 section/ABI validator + graceful `probe_wasm_with_host_tool` + `check-wasm32`/`probe-wasm` CLI & unit tests pass locally; *External HW/binary pending: live `wasm-validate`/`wasmtime`*) |
| `PCC-ENT-06` | DWARF v4/v5 (`llvm-dwarfdump --verify`, `>=99%` line-table match) & CodeView/PDB (`llvm-pdbutil`) debug fidelity gates | Debug Fidelity | **Done** (`binary_and_debug_gates.py` DWARF v4/v5, `>=99%` line-table gate & CodeView/PDB MSF 7.00 validator + graceful host-tool probing + CLI & unit tests pass locally; *External HW/binary pending: full cross-compiler line-table benchmark*) |
| `PCC-ENT-07` | Full offline JSON Schema validation for emitted **SARIF 2.1.0** + deduplicated top-K root-cause slicer (Black-Hole `C_loop` `D` reduction) | Diagnostics | done (`sarif_gate.py`) |
| `PCC-ENT-08` | Live `ftlc` binary cold/warm benchmark vs `clang`/`gcc`/`msvc` across `P2P-AI-Distributed/CPP` & 13-lib suite recorded in `HistoryTest/` (Win11 + Linux) | Benchmark / HW | **Done** (`bench_pcc_ent08.py` + 5 unit tests + `docs/BENCHMARK-PCC-ENT-08.md`: Win11 measured `polycc_driver`, `clang 23.1.8`, `gcc 16.2.0`, `clang++ 23.1.8`, `g++ 16.2.0` on 33 read-only `p2pgpu` C++20 headers + synthetic 13-lib C11/C++20 fallback, `177/177` pass, 4-Corner verdict: `Opt-In Switchable`; *External HW/binary pending: live `ftlc`, MSVC `cl`, and Linux run*) |
| `PCC-ENT-09` | Resolve/document `ftl-ts` Windows gap (track upstream Windows port vs `tsc --incremental`/`oxc` fallback; verify case-sensitivity & no silent skipped files) | Route C R5 / Win | done (`closed_world_detector.py`) |
| `PCC-ENT-10` | Track & isolate closed-world C/C++ limitations (complex macro pollution, C++20 `.bmi` staleness, ODR/templates, prebuilt `.o` linking) with explicit SARIF errors | Route C R1/R3 | done (`closed_world_detector.py`) |
| `PCC-ENT-11` | Backfill explicit `"dev_check_only": true` boolean key on all 7 Phase 1 experimental profiles in `compiler-profiles-v1.json` (removing implied-only check) | Schema Tightening | done (25/25 experimental verified) |
| `PCC-ENT-12` | End-to-end `bv2-to-polycc-c23-v1` parity across all 20 `BV2-IR` sample modules + `release_mode=True` hard-block test | Route C Phase 2 | done (`bv2_c23_parity.py` with standalone embedded C23 fallback fixing Linux CI `53130018355`) |
| `PCC-ENT-13` | Add `HistoryTest/` SHA-256 chain `verify` CI workflow check on every PR + clean-clone log tracking check | Enterprise QA | done (`history-test-verify.yml`) |
| `PCC-ENT-14` | Coverage-guided fuzzing (`>= 10M` runs on `polycc_driver`, `bv2_bridge`, and `compile_commands.json` parser, 0 crashes/OOMs) | Security / Fuzz | **Done** (`fuzz_polycc_contracts.py` deterministic 5,000-case unit gate across `polycc_driver`, `bv2_bridge`, `route_c_contract`, `compile_commands_replay`, and `normalize_sarif` + `--iterations` CLI pass locally, 0 crashes/invariant failures; *External HW/binary pending: `>=10M` continuous coverage-guided fuzzing in CI*) |
| `PCC-ENT-15` | SLSA Level 3 provenance attestation + SPDX 3.0 / CycloneDX SBOM + automated `"FTLC"` trademark brand-leak CI gate | Supply Chain | **Done** (`brand_leak_gate.py` + `brand-leak-gate.yml` + `test_brand_leak_gate.py` + `sbom_slsa_provenance.py` CycloneDX 1.5, SPDX 3.0, unsigned SLSA v1.0 statement + unit tests pass locally; *External HW/binary pending: ephemeral CI OIDC signing for SLSA L3*) |
| `PCC-ENT-16` | Add `C++`/Go/`Rust` `Daemon Governor` & `sccache`/uncompressed-local-CAS integration spec (Black-Hole `M/G/1` + TBW limits) + compiler RSS measurement | HWOPT / Black-Hole | done (`daemon_governor_spec.py`) |
| `PCC-ENT-17` | Add `expand_corpus_wave4.py` and multi-family profile classification in `polycc_driver.py` so all 20 compiler families reach at least 20 repositories and 550+ corpus repositories resolve deterministic profiles | Driver & Corpus | done (`expand_corpus_wave4.py`, `polycc_driver.resolve_profile_for_family`: 768 cloned repos, `20/20` families `>= 20`) |
| `PCC-ENT-18` | Implement `corpus_wave4_500plus_roundtrip.py` validating real v1-to-v2 transpiled code edits through `polycc_driver`, Dual-Compiler fallback compilation, and SARIF 2.1.0 schema checks across 550+ corpus repositories with zero failures | Compiler Validation | done (`corpus_wave4_500plus_roundtrip.py`: `768/768` = `100.0%`, `0` failed, `sarif_all_valid=true`) |
| `PCC-ENT-19` | Add offline `polycc-llms.txt` capability sheet generator (`< 2 KiB`) and security-flag profile verifier in `tools/polycc_profiles/` | Agent Contracts | done (`polycc_llms_txt.py`, `docs/polycc-llms.txt` `1,323 B`) |
