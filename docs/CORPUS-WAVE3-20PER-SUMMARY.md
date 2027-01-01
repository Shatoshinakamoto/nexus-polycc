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
| `c-cjson` | `cJSON.h` | `0` / 29.56 | `0` / 35.83 | `True` | - |
| `c-curl` | `include/curl/curl.h` | `0` / 511.72 | `0` / 554.41 | `True` | - |
| `c-http-parser` | `http_parser.h` | `0` / 42.25 | `0` / 42.41 | `True` | - |
| `c-jq` | `src/builtin.h` | `0` / 40.32 | `0` / 44.51 | `True` | - |
| `c-klib` | `bgzf.h` | `0` / 47.7 | `0` / 49.9 | `True` | - |
| `c-libuv` | `include/uv.h` | `0` / 514.56 | `0` / 521.65 | `True` | - |
| `c-lua-src` | `lapi.h` | `0` / 40.67 | `0` / 44.56 | `True` | - |
| `c-lz4` | `lib/lz4.h` | `0` / 31.95 | `0` / 36.48 | `True` | - |
| `c-mbedtls` | `include/mbedtls/build_info.h` | `1` / 27.93 | `1` / 30.67 | `True` | missing_header_or_include_path |
| `c-miniz` | `miniz.h` | `1` / 48.21 | `1` / 30.6 | `True` | missing_header_or_include_path |
| `c-mruby` | `include/mrbconf.h` | `0` / 34.41 | `0` / 37.89 | `True` | - |
| `c-nanopb` | `include/nanopb/pb.h` | `0` / 42.59 | `0` / 45.76 | `True` | - |
| `c-redis` | `src/adlist.h` | `0` / 27.53 | `0` / 33.74 | `True` | - |
| `c-sds` | `sds.h` | `0` / 35.66 | `0` / 38.32 | `True` | - |
| `c-stb` | `stb_c_lexer.h` | `0` / 27.1 | `0` / 32.67 | `True` | - |
| `c-tinycc` | `include/float.h` | `0` / 26.51 | `0` / 32.73 | `True` | - |
| `c-unity-test` | `src/unity.h` | `0` / 45.15 | `0` / 51.02 | `True` | - |
| `c-xxhash` | `lib/xxh32_api.h` | `1` / 29.56 | `1` / 32.36 | `True` | other_compiler_diag |
| `c-zstd` | `lib/zdict.h` | `0` / 28.84 | `0` / 36.11 | `True` | - |
| `emb-etl` | `include/etl/absolute.h` | `1` / 41.8 | `1` / 47.09 | `True` | other_compiler_diag |
| `emb-fatfs` | `source/diskio.h` | `1` / 37.51 | `1` / 31.69 | `True` | other_compiler_diag |
| `emb-freertos` | `include/atomic.h` | `1` / 36.22 | `1` / 34.98 | `True` | other_compiler_diag |

## 3. Live C++17 Check (`clang++`)

| Repo | Header | `clang++` rc / ms | SARIF | Diag Categories |
|---|---|---|---|---|
| `cpp-abseil` | `ci/absl_alternate_options.h` | `0` / 39.59 | `True` (0) | other_compiler_diag |
| `cpp-benchmark` | `include/benchmark/benchmark.h` | `0` / 526.81 | `True` (0) | other_compiler_diag |
| `cpp-catch2` | `src/catch2/catch_all.hpp` | `1` / 530.76 | `True` (1) | missing_header_or_include_path |
| `cpp-cli11` | `include/CLI/App.hpp` | `0` / 1756.37 | `True` (0) | - |
| `cpp-doctest` | `doctest/doctest.h` | `0` / 50.1 | `True` (0) | other_compiler_diag |
| `cpp-entt` | `src/entt/entt.hpp` | `1` / 480.7 | `True` (5) | other_compiler_diag |
| `cpp-expected` | `include/tl/expected.hpp` | `0` / 230.89 | `True` (0) | - |
| `cpp-fmt` | `include/fmt/args.h` | `0` / 526.01 | `True` (0) | other_compiler_diag |
| `cpp-ggml` | `include/ggml-alloc.h` | `0` / 54.21 | `True` (0) | other_compiler_diag |
| `cpp-glm` | `glm/common.hpp` | `0` / 510.33 | `True` (0) | - |
| `cpp-imgui` | `imconfig.h` | `0` / 28.57 | `True` (0) | other_compiler_diag |
| `cpp-json-cpp` | `include/json/allocator.h` | `0` / 230.88 | `True` (0) | other_compiler_diag |
| `cpp-range-v3` | `include/concepts/compare.hpp` | `0` / 47.19 | `True` (0) | - |
| `cpp-re2` | `re2/bitmap256.h` | `1` / 47.73 | `True` (1) | missing_header_or_include_path |
| `cpp-simdjson` | `include/simdjson.h` | `0` / 1963.49 | `True` (0) | other_compiler_diag |
| `cpp-spdlog` | `include/spdlog/async.h` | `0` / 2795.29 | `True` (0) | other_compiler_diag |
| `cpp-tinyobjloader` | `src/tiny_obj_c.h` | `0` / 55.81 | `True` (0) | other_compiler_diag |
| `cpp-toml11` | `include/toml.hpp` | `0` / 1879.34 | `True` (0) | - |
| `cpp-yaml-cpp` | `include/yaml-cpp/anchor.h` | `0` / 43.22 | `True` (0) | other_compiler_diag |
| `pub-luau` | `extern/doctest.h` | `0` / 54.93 | `True` (0) | other_compiler_diag |
| `pub-ninja` | `src/browse.h` | `0` / 39.07 | `True` (0) | other_compiler_diag |
