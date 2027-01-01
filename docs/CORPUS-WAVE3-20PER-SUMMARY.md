# nexus-polycc Wave 3 — 20+-Per-Compiler Corpus & Dual-Compiler Parity Report

- **LLM Agent Credit:** Antigravity (Google DeepMind) — Gemini session executing Wave 3
- **Total Real Cloned Repos on Disk:** **`656`** (git-ignored `contextGitIgnored/corpus-tests/`, zero external source copied)
- **Compiler Families `>= 20` Repos:** **`9/20`** (honest deficits listed below)
- **Dual-Compiler C Check (`clang` vs `gcc`):** **`22` real repos tested**, **`16` both pass**, **`22/22` pass/fail parity**, `sarif_valid=True`
- **C++17 Check (`clang++`):** **`21` real repos tested**, **`18` clean pass**, remainder emitted valid classified SARIF 2.1.0 diagnostics
- **Honest Gap Note:** `ftlc` binary is not installed on this Windows host (`PCC-ENT-08` open), and `0/34` profiles are production-certified.

## 1. Compiler Family Coverage Scorecard (Target: `>= 20` Repos)

| Compiler Family | Cloned Repos | `>= 20` Met? |
|---|---:|---|
| `c` | `24` | YES |
| `embedded_c` | `15` | NO (deficit 5) |
| `cpp` | `23` | YES |
| `rust` | `21` | YES |
| `go` | `21` | YES |
| `dotnet` | `21` | YES |
| `jvm` | `20` | YES |
| `js_ts` | `19` | NO (deficit 1) |
| `python` | `21` | YES |
| `zig` | `19` | NO (deficit 1) |
| `hdl` | `17` | NO (deficit 3) |
| `vhdl` | `5` | NO (deficit 15) |
| `fortran` | `17` | NO (deficit 3) |
| `pascal` | `18` | NO (deficit 2) |
| `asm` | `15` | NO (deficit 5) |
| `wasm` | `20` | YES |
| `gpu_shader` | `22` | YES |
| `cobol` | `5` | NO (deficit 15) |
| `ada` | `4` | NO (deficit 16) |
| `gdscript` | `3` | NO (deficit 17) |

## 2. Live C Differential Check (`clang` vs `gcc`)

| Repo | Header | `clang` rc / ms | `gcc` rc / ms | Parity | Diag Categories |
|---|---|---|---|---|---|
| `c-cjson` | `cJSON.h` | `0` / 53.62 | `0` / 97.54 | `True` | - |
| `c-curl` | `include/curl/curl.h` | `0` / 695.83 | `0` / 610.94 | `True` | - |
| `c-http-parser` | `http_parser.h` | `0` / 52.92 | `0` / 98.49 | `True` | - |
| `c-jq` | `src/builtin.h` | `0` / 63.15 | `0` / 96.94 | `True` | - |
| `c-klib` | `bgzf.h` | `0` / 74.07 | `0` / 99.72 | `True` | - |
| `c-libuv` | `include/uv.h` | `0` / 701.55 | `0` / 601.02 | `True` | - |
| `c-lua-src` | `lapi.h` | `0` / 57.24 | `0` / 100.12 | `True` | - |
| `c-lz4` | `lib/lz4.h` | `0` / 53.6 | `0` / 96.51 | `True` | - |
| `c-mbedtls` | `include/mbedtls/build_info.h` | `1` / 33.61 | `1` / 47.51 | `True` | missing_header_or_include_path |
| `c-miniz` | `miniz.h` | `1` / 61.13 | `1` / 61.86 | `True` | missing_header_or_include_path |
| `c-mruby` | `include/mrbconf.h` | `0` / 40.92 | `0` / 73.49 | `True` | - |
| `c-nanopb` | `include/nanopb/pb.h` | `0` / 49.8 | `0` / 80.03 | `True` | - |
| `c-redis` | `src/adlist.h` | `0` / 32.05 | `0` / 59.69 | `True` | - |
| `c-sds` | `sds.h` | `0` / 44.29 | `0` / 69.58 | `True` | - |
| `c-stb` | `stb_c_lexer.h` | `0` / 37.79 | `0` / 45.26 | `True` | - |
| `c-tinycc` | `include/float.h` | `0` / 34.18 | `0` / 44.55 | `True` | - |
| `c-unity-test` | `src/unity.h` | `0` / 55.79 | `0` / 71.97 | `True` | - |
| `c-xxhash` | `lib/xxh32_api.h` | `1` / 38.92 | `1` / 46.54 | `True` | other_compiler_diag |
| `c-zstd` | `lib/zdict.h` | `0` / 33.99 | `0` / 60.03 | `True` | - |
| `emb-etl` | `include/etl/absolute.h` | `1` / 59.05 | `1` / 70.96 | `True` | other_compiler_diag |
| `emb-fatfs` | `source/diskio.h` | `1` / 38.04 | `1` / 45.07 | `True` | other_compiler_diag |
| `emb-freertos` | `include/atomic.h` | `1` / 53.42 | `1` / 46.89 | `True` | other_compiler_diag |

## 3. Live C++17 Check (`clang++`)

| Repo | Header | `clang++` rc / ms | SARIF | Diag Categories |
|---|---|---|---|---|
| `cpp-abseil` | `ci/absl_alternate_options.h` | `0` / 52.26 | `True` (0) | other_compiler_diag |
| `cpp-benchmark` | `include/benchmark/benchmark.h` | `0` / 822.84 | `True` (0) | other_compiler_diag |
| `cpp-catch2` | `src/catch2/catch_all.hpp` | `1` / 847.39 | `True` (1) | missing_header_or_include_path |
| `cpp-cli11` | `include/CLI/App.hpp` | `0` / 2219.8 | `True` (0) | - |
| `cpp-doctest` | `doctest/doctest.h` | `0` / 82.68 | `True` (0) | other_compiler_diag |
| `cpp-entt` | `src/entt/entt.hpp` | `1` / 733.35 | `True` (5) | other_compiler_diag |
| `cpp-expected` | `include/tl/expected.hpp` | `0` / 343.19 | `True` (0) | - |
| `cpp-fmt` | `include/fmt/args.h` | `0` / 816.87 | `True` (0) | other_compiler_diag |
| `cpp-ggml` | `include/ggml-alloc.h` | `0` / 69.18 | `True` (0) | other_compiler_diag |
| `cpp-glm` | `glm/common.hpp` | `0` / 535.37 | `True` (0) | - |
| `cpp-imgui` | `imconfig.h` | `0` / 36.7 | `True` (0) | other_compiler_diag |
| `cpp-json-cpp` | `include/json/allocator.h` | `0` / 319.2 | `True` (0) | other_compiler_diag |
| `cpp-range-v3` | `include/concepts/compare.hpp` | `0` / 41.03 | `True` (0) | - |
| `cpp-re2` | `re2/bitmap256.h` | `1` / 60.03 | `True` (1) | missing_header_or_include_path |
| `cpp-simdjson` | `include/simdjson.h` | `0` / 1537.46 | `True` (0) | other_compiler_diag |
| `cpp-spdlog` | `include/spdlog/async.h` | `0` / 2800.45 | `True` (0) | other_compiler_diag |
| `cpp-tinyobjloader` | `src/tiny_obj_c.h` | `0` / 49.1 | `True` (0) | other_compiler_diag |
| `cpp-toml11` | `include/toml.hpp` | `0` / 1827.02 | `True` (0) | - |
| `cpp-yaml-cpp` | `include/yaml-cpp/anchor.h` | `0` / 41.83 | `True` (0) | other_compiler_diag |
| `pub-luau` | `extern/doctest.h` | `0` / 58.7 | `True` (0) | other_compiler_diag |
| `pub-ninja` | `src/browse.h` | `0` / 33.56 | `True` (0) | other_compiler_diag |
