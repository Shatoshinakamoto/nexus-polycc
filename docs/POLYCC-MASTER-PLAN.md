# `nexus-polycc` — Polyglot Fast-Check Compiler Architecture Master Plan

> **Trademark & Attribution Notice:** `nexus-polycc` is a public fork of [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (**MIT License with runtime exception**, Copyright (c) 2026 Rysana, Inc.). **"FTLC" and its logo are trademarks of Rysana, Inc.** — renamed to `nexus-polycc` in direct compliance with Rysana's request (*"please give a modified version a different name"*). No affiliation or endorsement is implied.

**Vision:** Apply `ftlc`'s single-process, zero-dependency, whole-program fast-check architecture (*headers parsed once, no intermediate object files during dev-check, compile-time plugins, clear JSON diagnostics*) across **every major compiler frontend, IR, binary object format, debug format, and runtime ABI** — giving LLMs and developers (OS/kernel, systems, web, game-dev, GPU/shader, HDL, and legacy) **sub-second inner-loop verification** alongside our sibling [`Shatoshinakamoto/BloodV2`](https://github.com/Shatoshinakamoto/BloodV2) (`BV2-IR v1`).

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
