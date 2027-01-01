# nexus-polycc

**A trademark-safe polyglot fast-check compiler driver, diagnostic normalizer, and ABI/parity verification harness — built to work alongside [`nexus-blood`](https://github.com/Shatoshinakamoto/nexus-blood) (formerly `BloodV2`) under Route C.**

> [!IMPORTANT]
> **Fork & Trademark Notice:** `nexus-polycc` (`Shatoshinakamoto/nexus-polycc`, **MIT + runtime exception**) is a public fork of [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (Copyright (c) 2026 Rysana, Inc.), **renamed to respect Rysana, Inc.'s trademark on `"FTLC"`**. Automated CI ([`brand-leak-gate.yml`](.github/workflows/brand-leak-gate.yml)) enforces this boundary on every PR.
> **Dual-Compiler Hard Rule:** Every experimental profile carries explicit `"dev_check_only": true` + `"default_enabled": false` and is **hard-blocked from production release slots** (always ship releases with `Clang`/`GCC`/`MSVC`/`rustc`). **Status:** `0` of `34` profiles are production-certified today.

[Quick Start](#quick-start) · [Route C Role](#route-c-shared-corpus-with-bloodv2) · [Tutorials & Examples](#tutorials--working-examples) · [Measured Benchmarks](#measured-benchmarks-windows-vs-linux) · [Credits & Honest Comparison](#credits-honest-comparison--remaining-gaps)

---

## Why `nexus-polycc` Exists

Fast experimental compilers save massive edit-check-fix time — until a subtle miscompilation, missing Windows binary, noisy diagnostic dump, or accidental trademark/release leak breaks a real project.

Guided by the **Hybrid Universal Engineering Philosophy** (*explicit contracts, zero silent fallbacks, dual-compiler safety, and cold/warm empirical measurement*), `nexus-polycc` wraps C/C++/CUDA/GPU/legacy compiler profiles in a **zero-dependency, security-hardened, cross-OS verification layer** with offline **SARIF 2.1.0** diagnostics that shrink LLM retry-loop token costs (`C_loop`).

---

## What's Shipped & Verified Today

| Capability | Module / Workflow | Status |
|---|---|---|
| **34 Compiler & ABI Profiles** (`25/25` experimental explicitly `"dev_check_only": true` + mandatory non-experimental `production_fallback_id`) | [`profiles/`](profiles/) · [`polycc_driver.py`](tools/polycc_profiles/polycc_driver.py) | **Shipped** — `26/26` unit tests pass |
| **Safe `compile_commands.json` ingest & normalizer** (zero `shell=True`, rejects `..` traversal & shell metacharacters, caps entries/argv/tokens) | [`tools/polycc_profiles/polycc_driver.py`](tools/polycc_profiles/polycc_driver.py) | **Shipped** |
| **Offline SARIF 2.1.0 validator & top-K deduplicator (`PCC-ENT-07`)** (prevents duplicate diagnostic floods from blowing LLM context windows) | [`tools/polycc_profiles/sarif_gate.py`](tools/polycc_profiles/sarif_gate.py) | **Shipped** |
| **20-repo C/C++/CUDA/GPU Wave 2 replay + diagnostic root-cause classifier** (`mingw_dllimport_mismatch`, `win32_missing_include_or_posix_api`, `missing_generated_header`) | [`tools/polycc_profiles/corpus_wave2_cpp.py`](tools/polycc_profiles/corpus_wave2_cpp.py) | **Shipped** — Windows (`17/20`) & Linux (`18/20`) verified |
| **PE/COFF (`coff-x86-64`) & ELF64 ABI smokes (`PCC-ENT-02/03`)** | [`pe_abi_smoke.py`](tools/polycc_profiles/pe_abi_smoke.py) · [`elf_abi_smoke.py`](tools/polycc_profiles/elf_abi_smoke.py) | **Shipped** — verified live on Win & Linux CI |
| **Trademark hygiene CI gate (`PCC-ENT-15`)** | [`brand_leak_gate.py`](tools/polycc_profiles/brand_leak_gate.py) · [`brand-leak-gate.yml`](.github/workflows/brand-leak-gate.yml) | **Shipped** — CI green |
| **Cross-OS LF `HistoryTest/` SHA-256 chain (`PCC-ENT-13`)** (`unittest`, `node --test`, JSON count parser, `.gitattributes` `eol=lf`) | [`scripts/history_test.py`](scripts/history_test.py) | **Shipped** — `7/7` runs intact on Win, Linux CI & WSL2 |

---

## Quick Start

Prerequisites: **Python 3.10+** (zero `pip` packages) and `clang`/`gcc` (plus `binutils` `objdump`/`readelf` for ABI smokes).

```sh
git clone https://github.com/Shatoshinakamoto/nexus-polycc.git
cd nexus-polycc

# 1. Verify tamper-evident run ledger & trademark hygiene
python scripts/history_test.py verify
python tools/polycc_profiles/brand_leak_gate.py

# 2. Run the full profile, Route C contract, SARIF & driver test suite
python -m unittest discover -s tools/polycc_profiles -p "test_*.py" -v

# 3. Run host ABI smoke (PE/COFF on Windows, ELF64 on Linux)
python tools/polycc_profiles/pe_abi_smoke.py     # Windows
python tools/polycc_profiles/elf_abi_smoke.py    # Linux

# 4. Replay real C/C++/CUDA/GPU repos from your local corpus directory
python tools/polycc_profiles/corpus_wave2_cpp.py /path/to/corpus-tests
```

---

## Tutorials & Working Examples

### Tutorial 1: Validate `compile_commands.json` and Emit Compact SARIF 2.1.0 for an LLM

```python
import sys
sys.path.insert(0, "tools/polycc_profiles")
import polycc_driver, sarif_gate

# 1. Safe ingest (blocks shell injection & '..' path traversal; enforces dev-check mode)
entries = [{"directory": ".", "command": "clang -std=c11 -Wall -Wextra -c adler32.c", "file": "adler32.c"}]
ingested = polycc_driver.ingest_compile_commands(entries, mode="dev-check")

# 2. Normalize raw compiler stderr into validated SARIF 2.1.0 and slice to top-K unique causes
sarif = polycc_driver.normalize_sarif(
    "utils.h:92:9: error: call to undeclared function 'closesocket'\n"
    "utils.h:92:9: error: call to undeclared function 'closesocket'\n",
    tool_name="nexus-polycc",
)
assert sarif_gate.validate_sarif_210(sarif) == []
compact = sarif_gate.dedupe_sarif_top_k(sarif, max_results=10)
print(len(compact["runs"][0]["results"]))  # -> 1 unique root cause
```

### Tutorial 2: Enforce the Dual-Compiler Release Gate in CI

```python
import sys
sys.path.insert(0, "tools/polycc_profiles")
import polycc_driver

doc = polycc_driver.load_all_profiles()
# Raises ValueError if any experimental profile tries to set default_enabled: true
# or claim role: "production" without a non-experimental fallback!
polycc_driver.validate_profiles(doc)
print("Verified", len(doc["profiles"]), "profiles safely.")
```

### Tutorial 3: Check Real-World C/C++ Portability Across Windows & Linux

Run `corpus_wave2_cpp.py` locally on Windows and in [`.github/workflows/linux-corpus-replay.yml`](.github/workflows/linux-corpus-replay.yml) on `ubuntu-latest`. Every diagnostic receives an LLM-actionable root-cause tag (`mingw_dllimport_mismatch`, `win32_missing_include_or_posix_api`, or `missing_generated_header`) plus validated SARIF 2.1.0 output.

---

## Measured Benchmarks (Windows vs. Linux)

All numbers are captured from [`HistoryTest/`](HistoryTest/INDEX.csv) and GitHub Actions `ubuntu-latest` run `53115179894`. **No unmeasured compiler speedups are fabricated.**

### Wave 2 `20`-Repo C/C++/CUDA/GPU Corpus Replay (Same Shared Corpus as `BloodV2`)
| Metric | Windows (`MinGW clang`) | Linux (`ubuntu-latest` glibc `clang`) |
|---|---:|---:|
| Portable repos passed | **`17/20`** | **`18/20`** (`karpathy/llm.c` passes on Linux!) |
| Real cross-OS defects caught | `2` (`onetrueawk`, `llm.c`) | `1` (`onetrueawk/b.c`) |
| Kernel freestanding skipped (`CCR-6`) | `1` (`KernelPatch`) | `1` (`KernelPatch`) |
| Validated SARIF 2.1.0 diagnostics | `21` (`0` schema errors) | `2` (`0` schema errors) |
| Host ABI smoke | `coff-x86-64` **pass** | `ELF64` (`984 B`) **pass** |

### Empirical C/C++ Header-Tax Measurement (Why Modularity & Fast-Check Matter)
Measured directly via `clang` / `clang++ -fsyntax-only` on the Wave 2 corpus:

| Header / File | Windows Cold ms | Linux Cold ms | Takeaway |
|---|---:|---:|---|
| `cpp-spdlog/include/spdlog/spdlog.h` | `2,867.54` | `2,015.59` | Monolithic C++ header tax |
| `pub-nlohmann-json/single_include/nlohmann/json.hpp` | `2,029.51` | `2,199.69` | Single-include template expansion cost |
| `cpp-simdjson/singleheader/simdjson.h` | `1,501.09` | `1,181.92` | Heavy single-header parse |
| `pub-raylib/src/raylib.h` | **`41.50`** | **`21.04`** | **~69–96× faster** than `spdlog.h` |
| `c-klib/kvec.h` | **`43.78`** | **`18.10`** | Modular C header baseline |
| `cpp-ggml/include/ggml.h` | **`53.88`** | **`23.44`** | Lean inference C ABI header |

### Real Cross-OS Portability Bugs Caught Live
- **`karpathy/llm.c/llmc/tokenizer.h`:** failed Windows MinGW (`utils.h:92` missing `<winsock2.h>` for `closesocket`; `utils.h:184` 2-arg POSIX `mkdir`), **passed Linux glibc (`37.03 ms`, `0` warnings)**.
- **`onetrueawk/b.c`:** `10` MinGW `popen`/`dllimport` diagnostics (`proto.h:196`) on Windows vs. `1` diagnostic on Linux.
- **`HistoryTest/` CRLF→LF chain break:** caught on first Linux CI run and fixed (`768bd58`) with canonical LF writes + `.gitattributes`.

---

## Route C: Shared Corpus with `BloodV2`

`nexus-polycc` intentionally validates the **20 C/C++/CUDA/GPU/build/kernel repos** from the exact same **482-repo Wave 2 corpus** scanned by [`Shatoshinakamoto/nexus-blood`](https://github.com/Shatoshinakamoto/nexus-blood) (formerly `BloodV2`):
- **C/C++/CUDA/GPU/build/kernel repos** → `nexus-polycc` (`compile_commands.json`, SARIF 2.1.0, `PE/COFF` & `ELF64` ABI parity).
- **Non-C/C++ ecosystems** (`python`, `rust`, `go`, `ts`, `java`, `csharp`, `lean4`, `haskell`, `verilog`, etc.) → `BloodV2` (`workspace_setup.py` v3, `shadow_workspace.py`, `bv2_debug.py`, 20-target `BV2-IR v1` emitter) or each ecosystem's native Tier-0 checker.

---

## Credits, Honest Comparison & Remaining Gaps

- **Upstream [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc)** (MIT + runtime exception, Copyright (c) 2026 Rysana, Inc.; LLVM libc & Arm Optimized Routines under Apache-2.0 with LLVM exceptions — see [`LICENSE`](LICENSE)). Upstream reports fast builds (`41×` faster build in Lemire's 13-lib benchmark) for C23/C++23 + `ftl-ts`.
- **Verified upstream limitations motivating `nexus-polycc`:** launched `2026-12-25` with **no native Windows `ftl-ts` binary**, no LSP/stable public API yet, `~8%` slower avg runtime (`-31%` worst case on `fast_float`) vs mature optimizing compilers, and closed-world C/C++ limitations. `nexus-polycc` enforces dev-check-only separation, Windows fallback (`npx tsc --noEmit --incremental`), SARIF 2.1.0 validation, trademark CI gating, and cross-OS ABI/replay checks.
- **Honest open gaps (not claimed done):**
  - `ftlc` binary is **not yet installed on our Windows test host** (`ftlc: not_installed`), so `PCC-ENT-08` (live head-to-head `ftlc` vs `clang`/`gcc`/`msvc` speed benchmark) remains **open**.
  - `PCC-ENT-01` SQLite & Linux Kbuild QEMU sandbox slices remain **open** (`KernelPatch` skipped safely under `CCR-6`).
  - `0/34` profiles are production-certified; see [`docs/POLYCC-MASTER-PLAN.md`](docs/POLYCC-MASTER-PLAN.md) (`PCC-ENT-01..16`).
- **Executing LLM Agent Credit:** Test runs, replays, SARIF/ABI/trademark gates, cross-OS fixes, and documentation prepared with **Antigravity (Google DeepMind) — Gemini session**.

---

## Upstream Docs & License

- Original upstream compiler docs remain intact under [`docs/`](docs/start-here.md), [`docs/plugins.md`](docs/plugins.md), [`docs/build.md`](docs/build.md), and [`ts/readme.md`](ts/readme.md).
- Licensed under **MIT + runtime exception** ([`LICENSE`](LICENSE)). `"FTLC"` and its logo are trademarks of Rysana, Inc.; `nexus-polycc` is an independent modified fork.
