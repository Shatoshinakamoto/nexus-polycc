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
