# PCC-ENT-08 Benchmark Report — Cold/Warm Wall-Clock, RSS & 4-Corner Square Gate

- **Generated (UTC):** `2027-01-01T11:50:35Z`
- **Platform:** `Windows-11-10.0.26300-SP0` (`AMD64`, `24` logical CPUs, Python `3.14.10`)
- **Compilers Present:** `clang, gcc, clang++, g++`
- **Compilers Absent:** `cl, ftlc`
- **Live `ftlc` Binary Present:** **`False`** (probed on PATH; no timings fabricated)
- **Warm Runs per Suite:** `2`
- **Overall 4-Corner Square Gate Verdict:** **`Opt-In Switchable`** — PCC-ENT-08 retained as Opt-In Switchable: warm p95 1685.835 ms/hdr >= 250 ms; live ftlc binary absent; experimental dev-check-only (Dual-Compiler Hard Rule); requires external toolchain/SDK.

> **Cold Scope Honesty Note:** First un-warmed invocation per suite inside this process; OS filesystem page cache is NOT dropped (requires elevated privileges).
> **RSS Measurement Caveat:** On Windows, `K32GetProcessMemoryInfo` reads the direct child handle only; single-process drivers (`clang`/`clang++`) report frontend RSS, whereas multi-process drivers (`gcc`/`g++`) spawn `cc1`/`cc1plus` grandchildren so reported `Peak Child RSS` reflects only the lightweight driver wrapper (and `-fsyntax-only` on header files may emit `-Wpragma-once-outside-header`, normalized into valid SARIF 2.1.0 warnings).
> **Attribution Note:** External upstream `rysana-os/ftlc` binary is probed only for empirical comparison; `nexus-polycc` respects Rysana, Inc.'s trademark policy.

## 1. Host Compiler Probe

| Binary | Status | Version | Path / Reason |
|---|---|---|---|
| `clang` | `present` | `clang version 23.1.8 (https://github.com/msys2/MINGW-packages ed04e36a0233efccfde5f923eaadc0da83971802)` | `C:\msys64\mingw64\bin\clang.EXE` |
| `gcc` | `present` | `gcc.EXE (Rev6, Built by MSYS2 project) 16.2.0` | `C:\msys64\mingw64\bin\gcc.EXE` |
| `clang++` | `present` | `clang version 23.1.8 (https://github.com/msys2/MINGW-packages ed04e36a0233efccfde5f923eaadc0da83971802)` | `C:\msys64\mingw64\bin\clang++.EXE` |
| `g++` | `present` | `g++.EXE (Rev6, Built by MSYS2 project) 16.2.0` | `C:\msys64\mingw64\bin\g++.EXE` |
| `cl` | `absent` | — | cl binary not found on PATH |
| `ftlc` | `absent` | — | external ftlc binary not found on PATH; live comparison pending binary availability |

## 2. Fixtures

| Suite | Present | Count | Std | SHA-256 (16 hex) | Notes |
|---|---|---:|---|---|---|
| `p2pgpu_headers` | `True` | `33` | `-std=c++20` | `eb15f440065de922` | read-only external monorepo headers |
| `synthetic_13lib_c` | `True` | `13` | `-std=c11` | `abcaf5a39b89bafe` | deterministic synthetic 13-lib fallback |
| `synthetic_13lib_cpp` | `True` | `13` | `-std=c++20` | `671042c3369cee83` | deterministic synthetic 13-lib fallback |

## 3. Cold vs. Warm Wall-Clock & RSS Measurements

| Suite | Target | Status | Pass/Total | Cold Total (ms) | Cold p95/hdr (ms) | Warm Median (ms) | Warm p95/hdr (ms) | Cold/Warm Ratio | Peak Child RSS (MiB) | Cold Parent RSS Δ (MiB) | SARIF (ok/bad) | 4-Corner Verdict |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| `p2pgpu_headers` | `polycc_driver` | `measured` | `33/33` | 251.37 | 7.62 | 195.89 | 5.97 | 1.283 | n/a | 0.145 | `1/0` | **Default-On** |
| `p2pgpu_headers` | `clang++` | `measured` | `33/33` | 26051.32 | 1651.83 | 27666.07 | 1685.84 | 0.942 | 168.449 | 0.007 | `0/0` | **Opt-In Switchable** |
| `p2pgpu_headers` | `g++` | `measured` | `33/33` | 23017.74 | 1641.11 | 18494.28 | 1324.85 | 1.245 | 5.910 | 0.000 | `33/0` | **Opt-In Switchable** |
| `p2pgpu_headers` | `cl` | `absent` | `—` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `—` | **Opt-In Switchable** |
| `p2pgpu_headers` | `ftlc` | `absent` | `—` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `—` | **Opt-In Switchable** |
| `synthetic_13lib_c` | `polycc_driver` | `measured` | `13/13` | 157.25 | 12.10 | 153.24 | 11.80 | 1.026 | n/a | 0.039 | `1/0` | **Default-On** |
| `synthetic_13lib_c` | `clang` | `measured` | `13/13` | 466.17 | 51.57 | 464.18 | 39.68 | 1.004 | 26.215 | 0.007 | `0/0` | **Opt-In Switchable** |
| `synthetic_13lib_c` | `gcc` | `measured` | `13/13` | 525.70 | 47.01 | 516.01 | 47.22 | 1.019 | 5.895 | 0.000 | `13/0` | **Opt-In Switchable** |
| `synthetic_13lib_c` | `ftlc` | `absent` | `—` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `—` | **Opt-In Switchable** |
| `synthetic_13lib_cpp` | `polycc_driver` | `measured` | `13/13` | 165.15 | 12.70 | 162.15 | 12.54 | 1.018 | n/a | 0.016 | `1/0` | **Default-On** |
| `synthetic_13lib_cpp` | `clang++` | `measured` | `13/13` | 2272.91 | 183.10 | 2267.97 | 182.20 | 1.002 | 41.762 | 0.000 | `0/0` | **Opt-In Switchable** |
| `synthetic_13lib_cpp` | `g++` | `measured` | `13/13` | 1816.71 | 147.26 | 1877.05 | 156.38 | 0.968 | 5.895 | 0.000 | `13/0` | **Opt-In Switchable** |
| `synthetic_13lib_cpp` | `cl` | `absent` | `—` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `—` | **Opt-In Switchable** |
| `synthetic_13lib_cpp` | `ftlc` | `absent` | `—` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `—` | **Opt-In Switchable** |

## 4. 4-Corner Square Gate Breakdown

| Target | Disposition | Speed | Accuracy / Parity | Resource Usage | HW Floor / Anti-Bloat |
|---|---|---|---|---|---|
| `PCC-ENT-08` | **Opt-In Switchable** | `PENDING/FAIL` (warm p95/hdr=1685.835 ms (SLA < 250 ms)) | `PENDING/FAIL` (177/177 passed; live ftlc absent) | `PASS` (RSS=168.449 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=True, hard_invariant_failed=False) |
| `p2pgpu_headers:polycc_driver` | **Default-On** | `PASS` (warm p95/hdr=5.971 ms (SLA < 250 ms)) | `PASS` (33/33 passed) | `PASS` (RSS=0.145 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `PASS` (external_deps=False, experimental=False, hard_invariant_failed=False) |
| `p2pgpu_headers:clang++` | **Opt-In Switchable** | `PENDING/FAIL` (warm p95/hdr=1685.835 ms (SLA < 250 ms)) | `PASS` (33/33 passed) | `PASS` (RSS=168.449 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `p2pgpu_headers:g++` | **Opt-In Switchable** | `PENDING/FAIL` (warm p95/hdr=1324.851 ms (SLA < 250 ms)) | `PASS` (33/33 passed) | `PASS` (RSS=5.91 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `p2pgpu_headers:cl` | **Opt-In Switchable** | `PENDING/FAIL` (pending binary) | `PENDING/FAIL` (0/33 passed) | `PENDING/FAIL` (RSS not measured on this target/platform) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `p2pgpu_headers:ftlc` | **Opt-In Switchable** | `PENDING/FAIL` (pending binary) | `PENDING/FAIL` (0/33 passed; live ftlc absent) | `PENDING/FAIL` (RSS not measured on this target/platform) | `OPT-IN/FAIL` (external_deps=True, experimental=True, hard_invariant_failed=False) |
| `synthetic_13lib_c:polycc_driver` | **Default-On** | `PASS` (warm p95/hdr=11.799 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=0.039 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `PASS` (external_deps=False, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_c:clang` | **Opt-In Switchable** | `PASS` (warm p95/hdr=39.68 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=26.215 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_c:gcc` | **Opt-In Switchable** | `PASS` (warm p95/hdr=47.217 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=5.895 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_c:ftlc` | **Opt-In Switchable** | `PENDING/FAIL` (pending binary) | `PENDING/FAIL` (0/13 passed; live ftlc absent) | `PENDING/FAIL` (RSS not measured on this target/platform) | `OPT-IN/FAIL` (external_deps=True, experimental=True, hard_invariant_failed=False) |
| `synthetic_13lib_cpp:polycc_driver` | **Default-On** | `PASS` (warm p95/hdr=12.538 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=0.016 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `PASS` (external_deps=False, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_cpp:clang++` | **Opt-In Switchable** | `PASS` (warm p95/hdr=182.198 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=41.762 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_cpp:g++` | **Opt-In Switchable** | `PASS` (warm p95/hdr=156.375 ms (SLA < 250 ms)) | `PASS` (13/13 passed) | `PASS` (RSS=5.895 MiB (cap <= 512 MiB, min_free=1024 MiB)) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_cpp:cl` | **Opt-In Switchable** | `PENDING/FAIL` (pending binary) | `PENDING/FAIL` (0/13 passed) | `PENDING/FAIL` (RSS not measured on this target/platform) | `OPT-IN/FAIL` (external_deps=True, experimental=False, hard_invariant_failed=False) |
| `synthetic_13lib_cpp:ftlc` | **Opt-In Switchable** | `PENDING/FAIL` (pending binary) | `PENDING/FAIL` (0/13 passed; live ftlc absent) | `PENDING/FAIL` (RSS not measured on this target/platform) | `OPT-IN/FAIL` (external_deps=True, experimental=True, hard_invariant_failed=False) |

## 6. Reproducible JSON Payload

```json
{
  "schema": "nexus.polycc.bench.pcc_ent_08.v1",
  "gate": "PCC-ENT-08",
  "timestamp_utc": "2027-01-01T11:50:35Z",
  "environment": {
    "platform": "Windows-11-10.0.26300-SP0",
    "python": "3.14.10",
    "machine": "AMD64",
    "cpu_count": 24
  },
  "cold_scope": "First un-warmed invocation per suite inside this process; OS filesystem page cache is NOT dropped (requires elevated privileges).",
  "trademark_notice": "External upstream `rysana-os/ftlc` binary is probed only for empirical comparison; `nexus-polycc` respects Rysana, Inc.'s trademark policy.",
  "live_ftlc_present": false,
  "compilers": {
    "clang": {
      "name": "clang",
      "present": true,
      "status": "present",
      "path": "C:\\msys64\\mingw64\\bin\\clang.EXE",
      "version": "clang version 23.1.8 (https://github.com/msys2/MINGW-packages ed04e36a0233efccfde5f923eaadc0da83971802)",
      "reason": null
    },
    "gcc": {
      "name": "gcc",
      "present": true,
      "status": "present",
      "path": "C:\\msys64\\mingw64\\bin\\gcc.EXE",
      "version": "gcc.EXE (Rev6, Built by MSYS2 project) 16.2.0",
      "reason": null
    },
    "clang++": {
      "name": "clang++",
      "present": true,
      "status": "present",
      "path": "C:\\msys64\\mingw64\\bin\\clang++.EXE",
      "version": "clang version 23.1.8 (https://github.com/msys2/MINGW-packages ed04e36a0233efccfde5f923eaadc0da83971802)",
      "reason": null
    },
    "g++": {
      "name": "g++",
      "present": true,
      "status": "present",
      "path": "C:\\msys64\\mingw64\\bin\\g++.EXE",
      "version": "g++.EXE (Rev6, Built by MSYS2 project) 16.2.0",
      "reason": null
    },
    "cl": {
      "name": "cl",
      "present": false,
      "status": "absent",
      "path": null,
      "version": null,
      "reason": "cl binary not found on PATH"
    },
    "ftlc": {
      "name": "ftlc",
      "present": false,
      "status": "absent",
      "path": null,
      "version": null,
      "reason": "external ftlc binary not found on PATH; live comparison pending binary availability"
    }
  },
  "fixtures": {
    "p2pgpu_headers": {
      "present": true,
      "path": "A:/AntiGravity/Nexus-Mono-Repo/projects/nexus-p2p-network/P2P-AI-Distributed/CPP/runtime/include/p2pgpu",
      "header_count": 33,
      "std": "-std=c++20",
      "sha256_16": "eb15f440065de922",
      "read_only": true
    },
    "synthetic_13lib_c": {
      "present": true,
      "lib_count": 13,
      "std": "-std=c11",
      "sha256_16": "abcaf5a39b89bafe"
    },
    "synthetic_13lib_cpp": {
      "present": true,
      "lib_count": 13,
      "std": "-std=c++20",
      "sha256_16": "671042c3369cee83"
    }
  },
  "warm_runs": 2,
  "results": [
    {
      "suite": "p2pgpu_headers",
      "target": "polycc_driver",
      "scope": "in_process_driver_ingest_validate_scan",
      "present": true,
      "status": "measured",
      "headers": 33,
      "pass_count": 33,
      "fail_count": 0,
      "cold_total_ms": 251.372,
      "cold_per_header_median_ms": 7.617,
      "cold_per_header_p95_ms": 7.617,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        194.742,
        197.042
      ],
      "warm_total_median_ms": 195.892,
      "warm_total_p95_ms": 197.042,
      "warm_total_min_ms": 194.742,
      "warm_total_max_ms": 197.042,
      "warm_per_header_median_ms": 5.936,
      "warm_per_header_p95_ms": 5.971,
      "cold_to_warm_ratio": 1.283,
      "peak_child_rss_mib": null,
      "child_rss_method": "in_process_no_child",
      "parent_rss_before_mib": 26.441,
      "parent_rss_after_cold_mib": 26.586,
      "cold_parent_rss_delta_mib": 0.145,
      "warm_parent_rss_delta_max_mib": 0.219,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 1,
      "sarif_invalid_count": 0,
      "sample_failures": [],
      "meta": {
        "profiles_loaded": 34,
        "host_profiles_detected": 10,
        "entries_ingested": 33,
        "include_directives": 207,
        "pragma_once_count": 33,
        "macro_paste_headers": 0,
        "sarif_valid": true
      }
    },
    {
      "suite": "p2pgpu_headers",
      "target": "clang++",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c++20",
      "headers": 33,
      "pass_count": 33,
      "fail_count": 0,
      "cold_total_ms": 26051.319,
      "cold_per_header_median_ms": 684.578,
      "cold_per_header_p95_ms": 1651.826,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        26412.138,
        28920.007
      ],
      "warm_total_median_ms": 27666.073,
      "warm_total_p95_ms": 28920.007,
      "warm_total_min_ms": 26412.138,
      "warm_total_max_ms": 28920.007,
      "warm_per_header_median_ms": 672.596,
      "warm_per_header_p95_ms": 1685.835,
      "cold_to_warm_ratio": 0.942,
      "peak_child_rss_mib": 168.449,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 27.02,
      "parent_rss_after_cold_mib": 27.027,
      "cold_parent_rss_delta_mib": 0.007,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "p2pgpu_headers",
      "target": "g++",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c++20",
      "headers": 33,
      "pass_count": 33,
      "fail_count": 0,
      "cold_total_ms": 23017.735,
      "cold_per_header_median_ms": 630.017,
      "cold_per_header_p95_ms": 1641.107,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        18991.575,
        17996.985
      ],
      "warm_total_median_ms": 18494.28,
      "warm_total_p95_ms": 18991.575,
      "warm_total_min_ms": 17996.985,
      "warm_total_max_ms": 18991.575,
      "warm_per_header_median_ms": 466.321,
      "warm_per_header_p95_ms": 1324.851,
      "cold_to_warm_ratio": 1.245,
      "peak_child_rss_mib": 5.91,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 26.965,
      "parent_rss_after_cold_mib": 26.965,
      "cold_parent_rss_delta_mib": 0.0,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 33,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "p2pgpu_headers",
      "target": "cl",
      "scope": "host_compiler_fsyntax_only",
      "present": false,
      "status": "absent",
      "reason": "cl binary not found on PATH",
      "headers": 33,
      "pass_count": 0,
      "fail_count": 0,
      "cold_total_ms": null,
      "cold_per_header_median_ms": null,
      "cold_per_header_p95_ms": null,
      "warm_runs": 0,
      "warm_run_totals_ms": [],
      "warm_total_median_ms": null,
      "warm_total_p95_ms": null,
      "warm_total_min_ms": null,
      "warm_total_max_ms": null,
      "warm_per_header_median_ms": null,
      "warm_per_header_p95_ms": null,
      "cold_to_warm_ratio": null,
      "peak_child_rss_mib": null,
      "child_rss_method": "absent",
      "parent_rss_before_mib": null,
      "parent_rss_after_cold_mib": null,
      "cold_parent_rss_delta_mib": null,
      "warm_parent_rss_delta_max_mib": null,
      "parent_rss_method": "absent",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "p2pgpu_headers",
      "target": "ftlc",
      "scope": "host_compiler_fsyntax_only",
      "present": false,
      "status": "absent",
      "reason": "external ftlc binary not found on PATH; live comparison pending binary availability",
      "headers": 33,
      "pass_count": 0,
      "fail_count": 0,
      "cold_total_ms": null,
      "cold_per_header_median_ms": null,
      "cold_per_header_p95_ms": null,
      "warm_runs": 0,
      "warm_run_totals_ms": [],
      "warm_total_median_ms": null,
      "warm_total_p95_ms": null,
      "warm_total_min_ms": null,
      "warm_total_max_ms": null,
      "warm_per_header_median_ms": null,
      "warm_per_header_p95_ms": null,
      "cold_to_warm_ratio": null,
      "peak_child_rss_mib": null,
      "child_rss_method": "absent",
      "parent_rss_before_mib": null,
      "parent_rss_after_cold_mib": null,
      "cold_parent_rss_delta_mib": null,
      "warm_parent_rss_delta_max_mib": null,
      "parent_rss_method": "absent",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_c",
      "target": "polycc_driver",
      "scope": "in_process_driver_ingest_validate_scan",
      "present": true,
      "status": "measured",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 157.251,
      "cold_per_header_median_ms": 12.096,
      "cold_per_header_p95_ms": 12.096,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        153.393,
        153.093
      ],
      "warm_total_median_ms": 153.243,
      "warm_total_p95_ms": 153.393,
      "warm_total_min_ms": 153.093,
      "warm_total_max_ms": 153.393,
      "warm_per_header_median_ms": 11.788,
      "warm_per_header_p95_ms": 11.799,
      "cold_to_warm_ratio": 1.026,
      "peak_child_rss_mib": null,
      "child_rss_method": "in_process_no_child",
      "parent_rss_before_mib": 27.516,
      "parent_rss_after_cold_mib": 27.555,
      "cold_parent_rss_delta_mib": 0.039,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 1,
      "sarif_invalid_count": 0,
      "sample_failures": [],
      "meta": {
        "profiles_loaded": 34,
        "host_profiles_detected": 10,
        "entries_ingested": 13,
        "include_directives": 13,
        "pragma_once_count": 13,
        "macro_paste_headers": 0,
        "sarif_valid": true
      }
    },
    {
      "suite": "synthetic_13lib_c",
      "target": "clang",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c11",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 466.167,
      "cold_per_header_median_ms": 34.637,
      "cold_per_header_p95_ms": 51.566,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        453.622,
        474.739
      ],
      "warm_total_median_ms": 464.18,
      "warm_total_p95_ms": 474.739,
      "warm_total_min_ms": 453.622,
      "warm_total_max_ms": 474.739,
      "warm_per_header_median_ms": 34.493,
      "warm_per_header_p95_ms": 39.68,
      "cold_to_warm_ratio": 1.004,
      "peak_child_rss_mib": 26.215,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 27.555,
      "parent_rss_after_cold_mib": 27.562,
      "cold_parent_rss_delta_mib": 0.007,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_c",
      "target": "gcc",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c11",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 525.704,
      "cold_per_header_median_ms": 40.36,
      "cold_per_header_p95_ms": 47.008,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        486.554,
        545.475
      ],
      "warm_total_median_ms": 516.014,
      "warm_total_p95_ms": 545.475,
      "warm_total_min_ms": 486.554,
      "warm_total_max_ms": 545.475,
      "warm_per_header_median_ms": 37.901,
      "warm_per_header_p95_ms": 47.217,
      "cold_to_warm_ratio": 1.019,
      "peak_child_rss_mib": 5.895,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 27.562,
      "parent_rss_after_cold_mib": 27.562,
      "cold_parent_rss_delta_mib": 0.0,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 13,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_c",
      "target": "ftlc",
      "scope": "host_compiler_fsyntax_only",
      "present": false,
      "status": "absent",
      "reason": "external ftlc binary not found on PATH; live comparison pending binary availability",
      "headers": 13,
      "pass_count": 0,
      "fail_count": 0,
      "cold_total_ms": null,
      "cold_per_header_median_ms": null,
      "cold_per_header_p95_ms": null,
      "warm_runs": 0,
      "warm_run_totals_ms": [],
      "warm_total_median_ms": null,
      "warm_total_p95_ms": null,
      "warm_total_min_ms": null,
      "warm_total_max_ms": null,
      "warm_per_header_median_ms": null,
      "warm_per_header_p95_ms": null,
      "cold_to_warm_ratio": null,
      "peak_child_rss_mib": null,
      "child_rss_method": "absent",
      "parent_rss_before_mib": null,
      "parent_rss_after_cold_mib": null,
      "cold_parent_rss_delta_mib": null,
      "warm_parent_rss_delta_max_mib": null,
      "parent_rss_method": "absent",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_cpp",
      "target": "polycc_driver",
      "scope": "in_process_driver_ingest_validate_scan",
      "present": true,
      "status": "measured",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 165.145,
      "cold_per_header_median_ms": 12.703,
      "cold_per_header_p95_ms": 12.703,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        161.308,
        162.999
      ],
      "warm_total_median_ms": 162.154,
      "warm_total_p95_ms": 162.999,
      "warm_total_min_ms": 161.308,
      "warm_total_max_ms": 162.999,
      "warm_per_header_median_ms": 12.473,
      "warm_per_header_p95_ms": 12.538,
      "cold_to_warm_ratio": 1.018,
      "peak_child_rss_mib": null,
      "child_rss_method": "in_process_no_child",
      "parent_rss_before_mib": 27.562,
      "parent_rss_after_cold_mib": 27.578,
      "cold_parent_rss_delta_mib": 0.016,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 1,
      "sarif_invalid_count": 0,
      "sample_failures": [],
      "meta": {
        "profiles_loaded": 34,
        "host_profiles_detected": 10,
        "entries_ingested": 13,
        "include_directives": 65,
        "pragma_once_count": 13,
        "macro_paste_headers": 0,
        "sarif_valid": true
      }
    },
    {
      "suite": "synthetic_13lib_cpp",
      "target": "clang++",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c++20",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 2272.912,
      "cold_per_header_median_ms": 174.275,
      "cold_per_header_p95_ms": 183.096,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        2246.448,
        2289.494
      ],
      "warm_total_median_ms": 2267.971,
      "warm_total_p95_ms": 2289.494,
      "warm_total_min_ms": 2246.448,
      "warm_total_max_ms": 2289.494,
      "warm_per_header_median_ms": 173.664,
      "warm_per_header_p95_ms": 182.198,
      "cold_to_warm_ratio": 1.002,
      "peak_child_rss_mib": 41.762,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 27.578,
      "parent_rss_after_cold_mib": 27.578,
      "cold_parent_rss_delta_mib": 0.0,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_cpp",
      "target": "g++",
      "scope": "host_compiler_fsyntax_only",
      "present": true,
      "status": "measured",
      "std_flag": "-std=c++20",
      "headers": 13,
      "pass_count": 13,
      "fail_count": 0,
      "cold_total_ms": 1816.711,
      "cold_per_header_median_ms": 140.257,
      "cold_per_header_p95_ms": 147.261,
      "warm_runs": 2,
      "warm_run_totals_ms": [
        1859.48,
        1894.622
      ],
      "warm_total_median_ms": 1877.051,
      "warm_total_p95_ms": 1894.622,
      "warm_total_min_ms": 1859.48,
      "warm_total_max_ms": 1894.622,
      "warm_per_header_median_ms": 142.661,
      "warm_per_header_p95_ms": 156.375,
      "cold_to_warm_ratio": 0.968,
      "peak_child_rss_mib": 5.895,
      "child_rss_method": "windows_k32_peak_working_set",
      "parent_rss_before_mib": 27.578,
      "parent_rss_after_cold_mib": 27.578,
      "cold_parent_rss_delta_mib": 0.0,
      "warm_parent_rss_delta_max_mib": 0.0,
      "parent_rss_method": "windows_k32_working_set",
      "sarif_valid_count": 13,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_cpp",
      "target": "cl",
      "scope": "host_compiler_fsyntax_only",
      "present": false,
      "status": "absent",
      "reason": "cl binary not found on PATH",
      "headers": 13,
      "pass_count": 0,
      "fail_count": 0,
      "cold_total_ms": null,
      "cold_per_header_median_ms": null,
      "cold_per_header_p95_ms": null,
      "warm_runs": 0,
      "warm_run_totals_ms": [],
      "warm_total_median_ms": null,
      "warm_total_p95_ms": null,
      "warm_total_min_ms": null,
      "warm_total_max_ms": null,
      "warm_per_header_median_ms": null,
      "warm_per_header_p95_ms": null,
      "cold_to_warm_ratio": null,
      "peak_child_rss_mib": null,
      "child_rss_method": "absent",
      "parent_rss_before_mib": null,
      "parent_rss_after_cold_mib": null,
      "cold_parent_rss_delta_mib": null,
      "warm_parent_rss_delta_max_mib": null,
      "parent_rss_method": "absent",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    },
    {
      "suite": "synthetic_13lib_cpp",
      "target": "ftlc",
      "scope": "host_compiler_fsyntax_only",
      "present": false,
      "status": "absent",
      "reason": "external ftlc binary not found on PATH; live comparison pending binary availability",
      "headers": 13,
      "pass_count": 0,
      "fail_count": 0,
      "cold_total_ms": null,
      "cold_per_header_median_ms": null,
      "cold_per_header_p95_ms": null,
      "warm_runs": 0,
      "warm_run_totals_ms": [],
      "warm_total_median_ms": null,
      "warm_total_p95_ms": null,
      "warm_total_min_ms": null,
      "warm_total_max_ms": null,
      "warm_per_header_median_ms": null,
      "warm_per_header_p95_ms": null,
      "cold_to_warm_ratio": null,
      "peak_child_rss_mib": null,
      "child_rss_method": "absent",
      "parent_rss_before_mib": null,
      "parent_rss_after_cold_mib": null,
      "cold_parent_rss_delta_mib": null,
      "warm_parent_rss_delta_max_mib": null,
      "parent_rss_method": "absent",
      "sarif_valid_count": 0,
      "sarif_invalid_count": 0,
      "sample_failures": []
    }
  ],
  "verdicts": [
    {
      "target": "p2pgpu_headers:polycc_driver",
      "disposition": "Default-On",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=5.971 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "33/33 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=0.145 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": true,
          "detail": "external_deps=False, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "p2pgpu_headers:polycc_driver passed all 4 corners (warm p95 < 250 ms/hdr, 100% pass, low RSS, zero extra deps)."
    },
    {
      "target": "p2pgpu_headers:clang++",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "warm p95/hdr=1685.835 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "33/33 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=168.449 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "p2pgpu_headers:clang++ retained as Opt-In Switchable: warm p95 1685.835 ms/hdr >= 250 ms; requires external toolchain/SDK."
    },
    {
      "target": "p2pgpu_headers:g++",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "warm p95/hdr=1324.851 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "33/33 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=5.91 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "p2pgpu_headers:g++ retained as Opt-In Switchable: warm p95 1324.851 ms/hdr >= 250 ms; requires external toolchain/SDK."
    },
    {
      "target": "p2pgpu_headers:cl",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "pending binary"
        },
        "accuracy_parity": {
          "pass": false,
          "detail": "0/33 passed"
        },
        "resource_usage": {
          "pass": false,
          "detail": "RSS not measured on this target/platform"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "p2pgpu_headers:cl binary absent on host; no timings fabricated (pending live binary/HW)."
    },
    {
      "target": "p2pgpu_headers:ftlc",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "pending binary"
        },
        "accuracy_parity": {
          "pass": false,
          "detail": "0/33 passed; live ftlc absent"
        },
        "resource_usage": {
          "pass": false,
          "detail": "RSS not measured on this target/platform"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=True, hard_invariant_failed=False"
        }
      },
      "rationale": "p2pgpu_headers:ftlc binary absent on host; no timings fabricated (pending live binary/HW)."
    },
    {
      "target": "synthetic_13lib_c:polycc_driver",
      "disposition": "Default-On",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=11.799 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=0.039 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": true,
          "detail": "external_deps=False, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_c:polycc_driver passed all 4 corners (warm p95 < 250 ms/hdr, 100% pass, low RSS, zero extra deps)."
    },
    {
      "target": "synthetic_13lib_c:clang",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=39.68 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=26.215 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_c:clang retained as Opt-In Switchable: requires external toolchain/SDK."
    },
    {
      "target": "synthetic_13lib_c:gcc",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=47.217 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=5.895 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_c:gcc retained as Opt-In Switchable: requires external toolchain/SDK."
    },
    {
      "target": "synthetic_13lib_c:ftlc",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "pending binary"
        },
        "accuracy_parity": {
          "pass": false,
          "detail": "0/13 passed; live ftlc absent"
        },
        "resource_usage": {
          "pass": false,
          "detail": "RSS not measured on this target/platform"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=True, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_c:ftlc binary absent on host; no timings fabricated (pending live binary/HW)."
    },
    {
      "target": "synthetic_13lib_cpp:polycc_driver",
      "disposition": "Default-On",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=12.538 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=0.016 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": true,
          "detail": "external_deps=False, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_cpp:polycc_driver passed all 4 corners (warm p95 < 250 ms/hdr, 100% pass, low RSS, zero extra deps)."
    },
    {
      "target": "synthetic_13lib_cpp:clang++",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=182.198 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=41.762 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_cpp:clang++ retained as Opt-In Switchable: requires external toolchain/SDK."
    },
    {
      "target": "synthetic_13lib_cpp:g++",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": true,
          "detail": "warm p95/hdr=156.375 ms (SLA < 250 ms)"
        },
        "accuracy_parity": {
          "pass": true,
          "detail": "13/13 passed"
        },
        "resource_usage": {
          "pass": true,
          "detail": "RSS=5.895 MiB (cap <= 512 MiB, min_free=1024 MiB)"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_cpp:g++ retained as Opt-In Switchable: requires external toolchain/SDK."
    },
    {
      "target": "synthetic_13lib_cpp:cl",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "pending binary"
        },
        "accuracy_parity": {
          "pass": false,
          "detail": "0/13 passed"
        },
        "resource_usage": {
          "pass": false,
          "detail": "RSS not measured on this target/platform"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=False, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_cpp:cl binary absent on host; no timings fabricated (pending live binary/HW)."
    },
    {
      "target": "synthetic_13lib_cpp:ftlc",
      "disposition": "Opt-In Switchable",
      "corners": {
        "speed": {
          "pass": false,
          "detail": "pending binary"
        },
        "accuracy_parity": {
          "pass": false,
          "detail": "0/13 passed; live ftlc absent"
        },
        "resource_usage": {
          "pass": false,
          "detail": "RSS not measured on this target/platform"
        },
        "hw_floor_anti_bloat": {
          "pass": false,
          "detail": "external_deps=True, experimental=True, hard_invariant_failed=False"
        }
      },
      "rationale": "synthetic_13lib_cpp:ftlc binary absent on host; no timings fabricated (pending live binary/HW)."
    }
  ],
  "overall_verdict": {
    "target": "PCC-ENT-08",
    "disposition": "Opt-In Switchable",
    "corners": {
      "speed": {
        "pass": false,
        "detail": "warm p95/hdr=1685.835 ms (SLA < 250 ms)"
      },
      "accuracy_parity": {
        "pass": false,
        "detail": "177/177 passed; live ftlc absent"
      },
      "resource_usage": {
        "pass": true,
        "detail": "RSS=168.449 MiB (cap <= 512 MiB, min_free=1024 MiB)"
      },
      "hw_floor_anti_bloat": {
        "pass": false,
        "detail": "external_deps=True, experimental=True, hard_invariant_failed=False"
      }
    },
    "rationale": "PCC-ENT-08 retained as Opt-In Switchable: warm p95 1685.835 ms/hdr >= 250 ms; live ftlc binary absent; experimental dev-check-only (Dual-Compiler Hard Rule); requires external toolchain/SDK."
  }
}
```
