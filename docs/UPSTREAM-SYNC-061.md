# Upstream `0.5.10 -> 0.6.1` Clean-Room Sync Ledger & Read-Only Wizard (`nexus-polycc`)

- **Fork attribution:** Clean-room synchronization aligned with `rysana-os/ftlc` (`0.5.10 -> 0.6.1`, MIT with runtime exception). All branding in `nexus-polycc` preserves lowercase `readme.md` and honors upstream trademark hygiene (verified by `python tools/polycc_profiles/brand_leak_gate.py`).
- **Dual-Compiler Hard Rule:** Every added profile sets `experimental: true`, `default_enabled: false`, `dev_check_only: true`, and `release_eligible: false`. Release builds ALWAYS require production compilers (`nvcc`, `clang`, `gcc`, `cl.exe`).

## 1. Selective Parity Added in `tools/polycc_profiles/polycc_driver.py`

| Upstream Version / Ref | Feature / Fix | Implementation | Release Eligibility |
|---|---|---|---|
| `0.5.11` | Quadratic long-function scan mitigation | `scan_function_body_linear()` single-pass O(N) state machine (`MAX_SCAN_BYTES=1 MiB`, `MAX_SCAN_NESTING=128`, `MAX_OPS_PER_BYTE=8`) + `reject_superlinear_pattern()` rejecting nested quantifiers | N/A (safety guard) |
| `0.5.11` | C++ most-vexing-parse `int* p(decltype(box)::ptr);` | Verified live against host `clang++` and `g++` in `test_upstream_061_sync_and_wizard.py` | Verified via production compilers |
| `0.6.0` | CUDA dev-check profile (`nvcc`-compatible flag map) | `SYNC_060_DEV_CHECK_PROFILES["cuda-dev-check"]`, `map_cuda_dev_check_flags()`, `production_fallback_id: "clang-production"`, `production_compiler_required: "nvcc"` | **`dev_check_only: true`** (refuses `-O2`/`-O3`/`/O2`/`-DNDEBUG`/`--release` and `mode="production"`) |
| `0.6.0` | OpenMP C/C++ dev-check profile (`-fopenmp`) | `SYNC_060_DEV_CHECK_PROFILES["openmp-c-cpp"]`, `map_openmp_dev_check_flags()`, `production_fallback_id: "clang-production"` | **`dev_check_only: true`** (refuses release flags and `mode="production"`) |
| `0.6.1` (`#2444`) | Brace-init copy-constructor priority `X b({a})` | Verified live against host `clang++` and `g++` (copy ctor chosen over converting ctor) | Verified via production compilers |

> Note: Existing 3 JSON profile registries (`compiler-profiles-v1.json`, `os-gpu-profiles-v1.json`, `legacy-hdl-profiles-v1.json`) remain unchanged at 34 profiles so existing `enterprise_audit.py` and `test_polycc_driver.py` gates remain 100% consistent. Call `load_all_profiles_with_060()` for the merged 36-profile view.

## 2. Read-Only Repo Health Wizard (`NXH-CON-08`)

- **Module:** `tools/polycc_profiles/repo_health_wizard.py`
- **Guarantees:** `<1s` SLA budget, `read_only: true`, `files_written: 0`, zero subprocesses, zero script execution.
- **Security:** `os.lstat` symlink and Windows junction/mount-point refusal (`CWE-59`), Windows bare drive-prefix normalization (`C:` -> `C:\`), bounded walk (`4096` entries, depth `4`, `16` bounded OpenMP probes).
- **Output:** Structured JSON (`nexus.polycc.repo-health-wizard.v1`) + validated SARIF 2.1.0 (`tool.driver.name = "nexus-polycc"`).

## 3. Verification Commands

```powershell
Set-Location projects/nexus-polycc
python -m unittest discover -s tools/polycc_profiles -p "test_*.py"
python tools/polycc_profiles/brand_leak_gate.py
python tools/polycc_profiles/repo_health_wizard.py . --format both
```

## 4. Wave N6 Sync: `a7bc9d71f1ce..af021ce8d042` (`0.6.1 -> 0.6.2`)

- **Upstream range inspected:** `a7bc9d71f1ce..af021ce8d042` in `rysana-os/ftlc` (fetched into `$env:TEMP\ftlc-sync`).
- **Commit count:** 1 squashed release commit: `af021ce8d042e0b0b31d5b407c3276de04aacd6b` (`rysana-bot[bot]`, `2027-01-01T17:22:11Z`, subject: `ftlc 0.6.2`, 99 files changed: +1,237 / -46,655 lines, including 36 deleted duplicate files under `src/cuda/core_rt/`).
- **Attribution & brand hygiene:** Clean-room Python ports only inside `tools/polycc_profiles/`; `nexus-polycc/src/` and the 3 base JSON profile registries (34 profiles) remain unchanged; `load_all_profiles_with_060()` remains at 36 profiles; `load_all_profiles_with_062()` adds 1 opt-in dev-check profile (37 total). Lowercase `readme.md` preserved; zero uppercase upstream brand leaks introduced.
- **Dual-Compiler Hard Rule:** Every added dev-check profile sets `experimental: true`, `default_enabled: false`, `dev_check_only: true`, and `release_eligible: false`. Release builds ALWAYS require production compilers (`tsc`, `nvcc`, `clang`, `gcc`, `cl.exe`).

### 4.1 Commit Classification (`a7bc9d71f1ce..af021ce8d042`)

| Commit | Date (UTC) | Summary | Classification | Disposition |
|---|---|---|---|---|
| `af021ce8d042` | `2027-01-01` | Upstream `0.6.2` squashed release (99 files: DoS hardening `#2445`–`#2448`, CUDA `//@cuda` runtime dedup, Windows x64 experimental TS target, 14 perf cases `#2424`–`#2440`, release checksums/docs) | **Ported** (selective clean-room guards & dev-check profile) | Security/DoS guards, region validator, regex helpers, and `ts-x64-windows-dev-check` ported to `tools/polycc_profiles/`; upstream C++/IR/stdlib/checksums/src deletions skipped per breakdown below. |

### 4.2 Per-Area Breakdown Inside `af021ce8d042`

| Upstream Area / Refs | Files Touched Upstream | Classification | Local Implementation / Rationale |
|---|---|---|---|
| `#2445` Web/TLS memory accounting, shedding, tightened eviction | `src/rt/prelude/web.hpp`, `src/rt/prelude/tls.hpp`, `src/rt/prelude/x509.hpp`, `docs/ftl-libraries.md` | **Ported** | `upstream_062_guards.py`: `compute_connection_memory_bytes()` (sole-owner queued body + header weight `64 B/entry` + allocated capacities), `should_shed_buffer()` (`>16 KiB` empty), `should_evict_connection()` (`>32 KiB`, tightened from `64 KiB`), `reserve_tls_output_capacity()` (`size + n + n//512 + 64`, 2x growth). |
| `#2446` Slowloris & slow-reader deadline enforcement | `src/rt/prelude/web.hpp`, `docs/ftl-libraries.md` | **Ported** | `upstream_062_guards.py`: `extend_transfer_deadline_ms()` (`>= 250 B/s`, i.e., `4 ms/byte`, capped at `now_ms + max_timeout_ms`) + `check_deadline_remaining_ms()` raising `TimeoutError("timed out")` before I/O. |
| `#2447` Hostile X.509 name-constraint DoS budget & in-place ASCII suffix match | `src/rt/prelude/x509.hpp` | **Ported** | `upstream_062_guards.py`: `X509ConstraintBudget` (`16 MiB` byte-weighted work budget `(64 + rule_len) * (names + addrs)`) + `name_under_ascii_ci()` (strict dot boundary + wildcard exclusion overlap). |
| `#2448` Endless HTTP `1xx` interim response cap | `src/rt/prelude/web.hpp` | **Ported** | `upstream_062_guards.py`: `InterimResponseCounter` (counts `100 <= status < 200`, excludes `101`, raises `ValueError("too many interim answers")` past `100`). |
| CUDA runtime dedup (`//@cuda` / `//@else` / `//@end-cuda` non-nesting regions) | `src/tools/embed.h`, `src/cuda/tools/embed.h`, 36 deleted `src/cuda/core_rt/*`, `src/rt/{arch,os,prelude,runtime}/*` | **Ported** (validator/renderer) / **Skipped** (C/C++ runtime tree) | `upstream_062_guards.py`: `has_build_regions()`, `names_build_marker()`, `render_cuda_region_text()` (CRLF->LF, bounded `max_bytes`, rejects nested `//@cuda`, orphan/duplicate `//@else`, orphan `//@end-cuda`, unclosed `//@cuda`). Underlying `src/` runtime merge is out of scope for `tools/polycc_profiles/`. |
| Experimental Windows x64 TS checker binary + SHA-256 verification note + portable-from-source doc | `ts/readme.md`, `ts/docs/usage.md`, `docs/install.md` | **Ported** (`dev_check_only` profile) | `polycc_driver.py`: `SYNC_062_DEV_CHECK_PROFILES` (`ts-x64-windows-dev-check`, `experimental: true`, `default_enabled: false`, `dev_check_only: true`, `release_eligible: false`, `requires_sha256_verify: true`, `portable_avx2_required: false`, fallback `node-ts-check` / `tsc`), `map_ts_windows_dev_check_flags()`, and `slsa_sbom_gate.py` catalog registration blocking release attestation. |
| Regex start-anchor fast-path & Mode-3 mandatory-literal pre-filter | `src/rt/runtime/regex.c`, `plugins/regex/re.cpp` | **Ported** (guards) | `upstream_062_guards.py`: `is_start_anchored_pattern()` (rejects `(?m)`, unanchored branches, escaped `^`) and `extract_mandatory_literal()` (finite prefix window, max `64` chars, rejects top-level `|` and `(?i)`). Both invoke `polycc_driver.reject_superlinear_pattern()` first. |
| Quadratic temporary-lifetime scan (`#2424`–`#2440` class) | `src/front/sema_consteval.cpp` | **Already-solved** (scanner) / **Skipped** (C++ consteval) | `polycc_driver.scan_function_body_linear()` already enforces single-pass O(N) scanning with bounded bytes, nesting depth, and ops/char; C++ consteval `NatFenv` / AST batching lives in upstream `src/front/`. |
| Remaining 14 perf cases (`#2424`–`#2440`): dynamic `typeid` table, coroutines, string concat, float 3-way compare IR, narrow load forwarding, ranges, futures, softfloat f16/bf16, `wcwidth` BMP table | `src/front/{parser_impl.h,sema_classes.cpp,sema_coroutines.cpp,sema_library.cpp}`, `src/ir/{branches.cpp,memory.cpp,pipeline.cpp}`, `src/rt/prelude/{ranges.hpp,threads.hpp}`, `src/rt/runtime/{softfloat.c,softfloat_text.c,wchar.c}` | **Skipped** | Upstream compiler C++ frontend, IR optimizer, C++ stdlib prelude, and C runtime sources (`nexus-polycc/src/` is not synced in this profile/guard wave). |
| Release metadata, `checksums.txt`, `src/version.h`, `LICENSE` copy note, `docs/{cuda,ftl-libraries,plugins}.md` wording | `checksums.txt`, `src/version.h`, `LICENSE`, `docs/*.md`, `docs/changes/v0.6.2.md` | **Skipped** | Upstream prebuilt release hashes and wording updates; `nexus-polycc` performs its own reproducible checks and provenance gating. |

### 4.3 Wave N6 Verification Commands

```powershell
Set-Location projects/nexus-polycc
python -m unittest discover -s tools/polycc_profiles -p "test_*.py"
python tools/polycc_profiles/brand_leak_gate.py
python scripts/history_test.py verify
gitleaks detect --no-git --source docs/UPSTREAM-SYNC-061.md
gitleaks detect --no-git --source tools/polycc_profiles/upstream_062_guards.py
gitleaks detect --no-git --source tools/polycc_profiles/polycc_driver.py
gitleaks detect --no-git --source tools/polycc_profiles/slsa_sbom_gate.py
gitleaks detect --no-git --source tools/polycc_profiles/test_upstream_af021ce_sync.py
```
