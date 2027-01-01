# nexus-polycc

**A trademark-safe polyglot fast-check compiler driver, diagnostic normalizer, and ABI/parity verification harness — built to work alongside [`nexus-blood`](https://github.com/Shatoshinakamoto/nexus-blood) (formerly `BloodV2`) under Route C.**

> [!IMPORTANT]
> **Fork & Trademark Notice:** `nexus-polycc` (`Shatoshinakamoto/nexus-polycc`, **MIT + runtime exception**) is a public fork of [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) (Copyright (c) 2026 Rysana, Inc.), forked from upstream `master` commit [`7233e2ee3a1d51f7301efe9fee13c26480c48b9e`](https://github.com/rysana-os/ftlc/commit/7233e2ee3a1d51f7301efe9fee13c26480c48b9e) (`7233e2ee3a1`, `2026-12-31T12:36:18Z`, release `"ftlc 0.5.10"`; first fork commit [`577e9ef88929`](https://github.com/Shatoshinakamoto/nexus-polycc/commit/577e9ef88929d8e9179ea26cbb48d9d645c9006a)), **renamed to respect Rysana, Inc.'s trademark on `"FTLC"`**. Automated CI ([`brand-leak-gate.yml`](.github/workflows/brand-leak-gate.yml)) enforces this boundary on every push/PR, and upstream [`release.yml`](.github/workflows/release.yml) is **gated to `workflow_dispatch` only** with a fail-closed guard (`vars.ALLOW_UPSTREAM_FTLC_RELEASE == 'true'`) so frozen `ftlc-0.5.10` checksums and `"FTLC"`-titled releases never run from this fork.
> **Dual-Compiler Hard Rule:** Every experimental profile carries explicit `"dev_check_only": true` + `"default_enabled": false` and is **hard-blocked from production release slots** (always ship releases with `Clang`/`GCC`/`MSVC`/`rustc`). **Status:** `0` of `34` profiles are production-certified today.

[Quick Start](#quick-start) · [Route C Role](#route-c-shared-corpus-with-nexus-blood) · [Tutorials & Examples](#tutorials--working-examples) · [Measured Benchmarks](#measured-benchmarks-windows-vs-linux) · [Credits & Honest Gaps](#credits-honest-comparison--remaining-gaps)

---

## Why `nexus-polycc` Exists

Fast experimental compilers save huge edit-check-fix time — until a subtle miscompilation, missing Windows binary, noisy diagnostic dump, regex bypass, or accidental trademark/release leak breaks a real project.

Guided by the **Hybrid Universal Engineering Philosophy** (*explicit contracts, zero silent fallbacks, dual-compiler safety, and cold/warm empirical measurement*), `nexus-polycc` wraps C/C++/CUDA/GPU/legacy compiler profiles in a **zero-dependency, security-hardened, cross-OS verification layer** with offline **SARIF 2.1.0** diagnostics that shrink LLM retry-loop token costs (`C_loop`).

---

## What's Shipped & Verified Today

| Capability | Module / Workflow | Status |
|---|---|---|
| **Wave 4 `768`-repo real `v1 -> v2` edit & compiler validation (`PCC-ENT-17/18`)** (`768/768` = **`100.0%`**, `0` failed, **`20/20` compiler families `>= 20` repos**, `240` live native host compiler binaries + `528` Dual-Compiler C23 fallback `.o` builds, `sarif_all_valid=true`, `13/13` host matrix green) | [`corpus_wave4_500plus_roundtrip.py`](tools/polycc_profiles/corpus_wave4_500plus_roundtrip.py) · [`CORPUS-WAVE4-500PLUS-ROUNDTRIP-SUMMARY.md`](docs/CORPUS-WAVE4-500PLUS-ROUNDTRIP-SUMMARY.md) | **Shipped — `768/768` (`100.0%`)** |
| **Offline `polycc-llms.txt` capability sheet & security-flag audit (`PCC-ENT-19`)** (`1,323 B` `< 2 KiB`, `needs`/`fails`/`provide`, `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat-security`) | [`polycc_llms_txt.py`](tools/polycc_profiles/polycc_llms_txt.py) · [`docs/polycc-llms.txt`](docs/polycc-llms.txt) | **Shipped** — `63/63` unit tests pass |
| **34 Compiler & ABI Profiles** (`25/25` experimental explicitly `"dev_check_only": true` + mandatory non-experimental `production_fallback_id` + `resolve_profile_for_family()`) | [`profiles/`](profiles/) · [`polycc_driver.py`](tools/polycc_profiles/polycc_driver.py) | **Shipped** — `63/63` unit tests pass |
| **Hardened `compile_commands.json` ingest & normalizer** (zero `shell=True`, `\Z`-anchored `SAFE_FLAG_RE` preventing trailing-`\n` bypass, `..` fast-skip, `posixpath.normpath()` URI fix, `frozenset` release flags; **`2.72×` faster `_is_safe_token()`**: `116.06 → 42.73 ms` / `60k` tokens) | [`tools/polycc_profiles/polycc_driver.py`](tools/polycc_profiles/polycc_driver.py) | **Shipped (Pass-2 hardened)** |
| **Offline SARIF 2.1.0 validator & top-K deduplicator (`PCC-ENT-07`)** (`:` fast-skip in `normalize_sarif()`, stops duplicate diagnostic floods from blowing LLM context windows) | [`tools/polycc_profiles/sarif_gate.py`](tools/polycc_profiles/sarif_gate.py) | **Shipped** |
| **Wave 3 `656`-repo `20+`-per-compiler corpus & dual-compiler parity harness** (`22/22` `clang`/`gcc` C parity, `18/21` `clang++` C++17 pass, parallel 8w checks) | [`tools/polycc_profiles/corpus_wave3_20per.py`](tools/polycc_profiles/corpus_wave3_20per.py) | **Shipped** — **`3.28×` faster** (`15.654 s → 4.770 s`) |
| **Wave 2 `20`-repo C/C++/CUDA/GPU replay + diagnostic root-cause classifier** (`mingw_dllimport_mismatch`, `win32_missing_include_or_posix_api`, `missing_generated_header`) | [`tools/polycc_profiles/corpus_wave2_cpp.py`](tools/polycc_profiles/corpus_wave2_cpp.py) | **Shipped** — Win (`17/20`) & Linux (`18/20`) verified |
| **PE/COFF (`coff-x86-64`) & ELF64 ABI smokes (`PCC-ENT-02/03`)** | [`pe_abi_smoke.py`](tools/polycc_profiles/pe_abi_smoke.py) · [`elf_abi_smoke.py`](tools/polycc_profiles/elf_abi_smoke.py) | **Shipped** — verified live on Win & Linux CI |
| **Trademark hygiene CI gate (`PCC-ENT-15`) & gated `release.yml`** | [`brand_leak_gate.py`](tools/polycc_profiles/brand_leak_gate.py) · [`release.yml`](.github/workflows/release.yml) | **Shipped** — `3/3` CI green, zero stray releases |
| **Cross-OS LF `HistoryTest/` SHA-256 chain (`PCC-ENT-13`)** | [`scripts/history_test.py`](scripts/history_test.py) | **Shipped** — verified on Win, Linux CI & WSL2 |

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
python -m unittest discover -s tools/polycc_profiles -p "test_*.py" -t tools/polycc_profiles -v

# 3. Run host ABI smoke (PE/COFF on Windows, ELF64 on Linux)
python tools/polycc_profiles/pe_abi_smoke.py     # Windows
python tools/polycc_profiles/elf_abi_smoke.py    # Linux

# 4. Run Wave 3 dual-compiler parity replay on your local corpus directory
python tools/polycc_profiles/corpus_wave3_20per.py /path/to/corpus-tests
```

---

## Tutorials & Working Examples

### Tutorial 1: Validate `compile_commands.json` and Emit Compact SARIF 2.1.0 for an LLM

```python
import sys
sys.path.insert(0, "tools/polycc_profiles")
import polycc_driver, sarif_gate

# 1. Safe ingest (blocks shell injection, trailing '\n', and '..' traversal; enforces dev-check mode)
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

### Tutorial 3: Pair with `nexus-blood` `--sandbox-only` Handoff Manifests

When an LLM runs inside a restricted Python-only sandbox (`arena.ai`-style), `nexus-blood`'s `bv2_llm_api.py check --sandbox-only` emits `verification-handoff.json` tagged `"sandbox_verified_only"`. On the developer host or Linux/Windows CI, `nexus-polycc` completes the real Dual-Compiler Gate (`clang`/`gcc`/`clang++`, SARIF 2.1.0, `PE/COFF` & `ELF64` ABI smokes) before any release tag is ever produced.

---

## Measured Benchmarks (Windows vs. Linux)

All numbers are captured from [`HistoryTest/`](HistoryTest/INDEX.csv) and GitHub Actions `ubuntu-latest`. **No unmeasured compiler speedups are fabricated.**

### Wave 3 `656`-Repo Dual-Compiler Parity & Pass-1 Optimization
- **Corpus on disk:** **`656` real cloned public repos** (git-ignored `contextGitIgnored/corpus-tests/`, zero external source committed) — full report: [`docs/CORPUS-WAVE3-20PER-SUMMARY.md`](docs/CORPUS-WAVE3-20PER-SUMMARY.md).
- **Compiler families `>= 20` repos (`9/20` met):** `c=24`, `cpp=23`, `gpu_shader=22`, `rust=21`, `go=21`, `dotnet=21`, `python=21`, `jvm=20`, `wasm=20` (honest deficits: `js_ts=19`, `zig=19`, `pascal=18`, `hdl=17`, `fortran=17`, `embedded_c=15`, `asm=15`, `vhdl=5`, `cobol=5`, `ada=4`, `gdscript=3`).
- **`clang` vs `gcc` C parity:** **`22` real repos tested, `16` both pass, `22/22` pass/fail parity**, `sarif_all_valid=True` (`clang` ~12–25% faster per file).
- **`clang++` C++17 check:** **`21` real repos tested, `18` pass**, remainder emitted valid classified SARIF 2.1.0 diagnostics.
- **Measured parallelization win:** `corpus_wave3_20per.py` **`15.654 s` → `4.770 s` (`3.28×` faster, `-69.5%` latency)** via 8-worker header checks + `:` fast-skip in `normalize_sarif()`.
- **Real path bug caught & fixed:** `skypjack/entt` emitted `../core/../stl/bit.hpp` which falsely tripped `CWE-22` in `sarif_gate` — fixed via `posixpath.normpath()` (still rejects leading `../` escapes!).

### Wave 2 `20`-Repo Cross-OS Replay (Win vs. Linux glibc)
| Metric | Windows (`MinGW clang`) | Linux (`ubuntu-latest` glibc `clang`) |
|---|---:|---:|
| Portable repos passed | **`17/20`** | **`18/20`** (`karpathy/llm.c` passes on Linux!) |
| Real cross-OS defects caught | `2` (`onetrueawk`, `llm.c`) | `1` (`onetrueawk/b.c`) |
| Kernel freestanding skipped (`CCR-6`) | `1` (`KernelPatch`) | `1` (`KernelPatch`) |
| Validated SARIF 2.1.0 diagnostics | `21` (`0` schema errors) | `2` (`0` schema errors) |
| Host ABI smoke | `coff-x86-64` **pass** | `ELF64` (`984 B`) **pass** |

### Empirical C/C++ Header-Tax Measurement (`40–98×` Gap)
| Header / File | Windows Cold ms | Linux Cold ms | Takeaway |
|---|---:|---:|---|
| `cpp-spdlog/include/spdlog/spdlog.h` | `2,867.54` | `2,015.59` | Monolithic C++ header tax |
| `pub-nlohmann-json/single_include/nlohmann/json.hpp` | `2,029.51` | `2,199.69` | Single-include template expansion cost |
| `cpp-simdjson/singleheader/simdjson.h` | `1,501.09` | `1,181.92` | Heavy single-header parse |
| `pub-raylib/src/raylib.h` | **`41.50`** | **`21.04`** | **~69–96× faster** than `spdlog.h` |
| `c-klib/kvec.h` | **`43.78`** | **`18.10`** | Modular C header baseline |
| `cpp-ggml/include/ggml.h` | **`53.88`** | **`23.44`** | Lean inference C ABI header |

---

## Route C: Shared Corpus with `nexus-blood`

`nexus-polycc` shares the **`656`-repo corpus** with [`Shatoshinakamoto/nexus-blood`](https://github.com/Shatoshinakamoto/nexus-blood) (formerly `BloodV2`):
- **C/C++/CUDA/GPU/build/kernel repos** → `nexus-polycc` (`compile_commands.json`, SARIF 2.1.0, `PE/COFF` & `ELF64` ABI parity).
- **Non-C/C++ ecosystems, workspace setup, shadow workspaces & LLM API** → `nexus-blood` (`workspace_setup.py` v3, `shadow_workspace.py`, `bv2_llm_api.py`, `bv2_debug.py` v2, 20-target `BV2-IR v1` emitter).
- **Production release artifacts** → always `Clang`/`GCC`/`MSVC`/`rustc`/`go`/`tsc` (Dual-Compiler Hard Rule).

---

## Credits, Honest Comparison & Remaining Gaps

- **Fork Provenance (`nexus-polycc` ← `rysana-os/ftlc`):** Forked from [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc) branch `master` at exact commit [`7233e2ee3a1d51f7301efe9fee13c26480c48b9e`](https://github.com/rysana-os/ftlc/commit/7233e2ee3a1d51f7301efe9fee13c26480c48b9e) (`2026-12-31T12:36:18Z`, upstream release `"ftlc 0.5.10"`). First fork commit on `Shatoshinakamoto/nexus-polycc` (`master`): [`577e9ef88929d8e9179ea26cbb48d9d645c9006a`](https://github.com/Shatoshinakamoto/nexus-polycc/commit/577e9ef88929d8e9179ea26cbb48d9d645c9006a) (`2026-12-31T07:58:06-05:00`).
- **Upstream [`rysana-os/ftlc`](https://github.com/rysana-os/ftlc)** (MIT + runtime exception, Copyright (c) 2026 Rysana, Inc.; LLVM libc & Arm Optimized Routines under Apache-2.0 with LLVM exceptions — see [`LICENSE`](LICENSE)). Upstream reports fast builds (`41×` faster build in Lemire's 13-lib benchmark) for C23/C++23 + `ftl-ts`.
- **Verified upstream limitations where `ftlc` fell short of drop-in replacement claims:** launched `2026-12-25` with **no native Windows `ftl-ts` binary**, no LSP/stable public API yet, `~8%` slower avg runtime (`-31%` worst case on `fast_float`) vs mature optimizing compilers, early AVX/SSE codegen bugs, and closed-world C/C++ limitations. `nexus-polycc` enforces dev-check-only separation, Windows fallback (`npx tsc --noEmit --incremental`), `\Z`-hardened ingest, SARIF 2.1.0 validation, trademark CI gating, and cross-OS ABI/replay checks.
- **Honest open gaps (not claimed done):**
  - `ftlc` binary is **not yet installed on our Windows test host** (`ftlc: not_installed`), so `PCC-ENT-08` (live head-to-head `ftlc` vs `clang`/`gcc`/`msvc` speed benchmark) remains **open**.
  - `PCC-ENT-01` SQLite & Linux Kbuild QEMU sandbox slices remain **open** (`KernelPatch` skipped safely under `CCR-6`).
  - `11/20` compiler families are still below the `>= 20` Wave 3 target (`js_ts=19`, `zig=19`, `pascal=18`, `hdl=17`, `fortran=17`, `embedded_c=15`, `asm=15`, `vhdl=5`, `cobol=5`, `ada=4`, `gdscript=3`).
  - `0/34` profiles are production-certified; see [`docs/POLYCC-MASTER-PLAN.md`](docs/POLYCC-MASTER-PLAN.md) (`PCC-ENT-01..16`).
- **Executing LLM Agent Credit:** Test runs, replays, SARIF/ABI/trademark gates, cross-OS & regex fixes, optimization passes, and documentation prepared with **Antigravity (Google DeepMind) — Gemini session**.

---

## Upstream Docs & License

- Original upstream compiler docs remain intact under [`docs/`](docs/start-here.md), [`docs/plugins.md`](docs/plugins.md), [`docs/build.md`](docs/build.md), and [`ts/readme.md`](ts/readme.md).
- Licensed under **MIT + runtime exception** ([`LICENSE`](LICENSE)). `"FTLC"` and its logo are trademarks of Rysana, Inc.; `nexus-polycc` is an independent modified fork.
