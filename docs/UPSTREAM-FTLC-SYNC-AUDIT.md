# Upstream `rysana-os/ftlc` Sync Audit (`0.5.10 -> 0.6.1`)

- **Remote:** `upstream-ftlc` (`https://github.com/rysana-os/ftlc.git`, branch `master`)
- **Base commit:** `7233e2e`
- **Action:** Selectively ported `src/` and `ts/` from `upstream-ftlc/master` (`git checkout upstream-ftlc/master -- src/ ts/`).
- **Read-only re-audit (`2027-01-01`):** Compared `third_party/upstream/ftlc` against `projects/nexus-polycc` (SHA-256 normalized LF content comparison, read-only).

## 1. File-Tree & Content Delta Summary

| Path | Upstream | `nexus-polycc` | Content Diffs | Upstream-Only | Local-Only | Disposition |
|---|---:|---:|---:|---:|---:|---|
| `src/` | 897 | 898 | **0** | 0 | 1 | Synced to `0.6.1`; orphan noted below |
| `ts/` | 208 | 216 | **0** | 0 | 8 | Synced to `FTL TS 0.25.3`; orphans noted below |
| `plugins/` | 19 | 19 | **0** | 0 | 0 | Identical |
| `src/version.h` | `0.6.1` | `0.6.1` | **0** | — | — | Exact match |
| `ts/src/version.h` | `0.25.3` | `0.25.3` | **0** | — | — | Exact match |
| `LICENSE` | 2,294 B | 2,233 B | 1 line | — | — | Pending attribution sync (see §3) |
| `checksums.txt` | `0.6.1` (13) | `0.5.10` (12) | version delta | `ftlc-cuda-x64-linux` | — | Skipped intentionally (upstream binary hashes) |
| `.gitattributes` | 178 B | 205 B | 1 line | — | `HistoryTest/** text eol=lf` | Kept intentionally (cross-OS SHA-256 chain) |
| `docs/` | upstream set | fork set | 4 files | 6 files | 5 non-changelog files | Fork docs preserved; upstream docs pending brand-safe port |
| `.github/` | upstream CI | fork CI | 0 | 0 | 3 workflows | Kept intentionally (local gates) |

## 2. Orphan `0.5.10` Files Retained in `nexus-polycc` (Cleanup Backlog)

Because `git checkout upstream-ftlc/master -- src/ ts/` overlays added/updated files without deleting files removed upstream, **9 files** removed in `0.5.11..0.6.1` remain present locally with zero upstream counterparts (kept untouched during read-only audit; safe candidate cleanup after a clean build verification):

- `src/rt/runtime/sha256.c` (superseded by hardware SHA instructions in `ftl::sha256`, `0.6.0`)
- `ts/src/checker/pseudo_type_node_builder.cpp`
- `ts/src/declarations/check.cpp`
- `ts/src/declarations/errors.cpp`
- `ts/src/emit/declarations.cpp`
- `ts/src/emit/edits.cpp`
- `ts/src/emit/jsx.cpp`
- `ts/src/emit/lower.cpp`
- `ts/src/emit/modules.cpp`

## 3. Specific Deltas: Why Kept or Skipped

- **`LICENSE` (1-line attribution delta):** Upstream adds `and the copies of the last two in src/cuda/core_rt/runtime/, changed).` to the Apache-2.0-WITH-LLVM-exception math routine notice (`sinf, cosf, sincosf`). Flagged for the next attribution sync commit because `src/cuda/` is already present in `nexus-polycc` (`0` content diffs).
- **`checksums.txt` (`0.5.10` -> `0.6.1`):** Upstream adds `ftlc-cuda-x64-linux` and updates all binary tarball hashes for `0.6.1`. Skipped intentionally because `nexus-polycc` does not redistribute upstream-branded release binaries.
- **`.gitattributes`:** Local rule `HistoryTest/** text eol=lf` preserved so `scripts/history_test.py verify` produces identical SHA-256 chains across Windows and Linux ext4.
- **Upstream-only docs skipped pending brand-safe review:** `docs/changes/v0.5.11.md`, `docs/changes/v0.6.0.md`, `docs/changes/v0.6.1.md`, `docs/cuda.md`, `docs/cuda-benchmarks.md`, `docs/ftl-libraries.md`.
- **Modified upstream docs skipped pending brand-safe review:** `docs/build.md`, `docs/differences.md`, `docs/library.md`, `docs/start-here.md` (currently remain at `0.5.10` locally).
- **Notable upstream `0.5.11..0.6.1` changes already carried in `src/` & `ts/`:**
  - `0.5.11`: `FTL TS 0.25.3` (`--build` hang fix, quadratic long-function fix, 10–15% faster cold start) and `decltype(box)::ptr` parse fix.
  - `0.6.0`: Experimental `<ftl/crypto.h>`, `<ftl/tls.h>`, `<ftl/web.h>`, `<ftl/compress.h>`, `<ftl/json.h>`, `<ftl/jit.h>` libraries; experimental x86-64 Linux CUDA build (explicitly does **not** replace `nvcc` for production — matches our Dual-Compiler Hard Rule); HW SHA instructions in `ftl::sha256`; faster `std::to_chars`/`std::format`/`std::print` shortest doubles.
  - `0.6.1`: Regression fix for `X b({a})` choosing a converting constructor over the copy constructor (`#2444`).
- **Preserved local files (not overwritten):**
  - `readme.md` (lowercase, `nexus-polycc` branding)
  - `.github/workflows/release.yml` (gated)
  - `.github/workflows/brand-leak-gate.yml`, `history-test-verify.yml`, `linux-corpus-replay.yml`
  - `docs/CORPUS-WAVE3-20PER-SUMMARY.md`, `ENTERPRISE-VALIDATION-PLAN.md`, `POLYCC-MASTER-PLAN.md`, `UPSTREAM-FTLC-SYNC-AUDIT.md`, `polycc-llms.txt`
  - `tools/polycc_profiles/brand_leak_gate.py` and verification suite
  - `HistoryTest/`
- **Brand-leak gate:** `python tools/polycc_profiles/brand_leak_gate.py` -> `0` violations (`"ok": true`).
