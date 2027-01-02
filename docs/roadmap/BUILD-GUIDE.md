# nexus-polycc: how to build the open goals

Written 2027-01-02 for Google Antigravity (which builds) and Claude (which audits). Sources:
[POLYCC-MASTER-PLAN.md](../POLYCC-MASTER-PLAN.md) section 5 and
[ENTERPRISE-VALIDATION-PLAN.md](../ENTERPRISE-VALIDATION-PLAN.md). This page contains no checkboxes.
Shared folder rules: `docs/WORKING-GUIDE.md` at the top of the monolithic repository (`projects/nexus-polycc`).

`PCC-ENT-01..19` read "done", but several say that a run with the real tool or hardware is pending, and 0 of 34 compiler
profiles are production-certified. Those are the open goals.

Rules that stay: every experimental profile is dev-check only and off by default; releases are always built with Clang,
GCC, MSVC or rustc; the "FTLC" name never appears in output (`brand_leak_gate.py`).

## How completion is checked

A real tool ran on a named computer, the output is archived in `HistoryTest/`, the row's "pending" note is replaced by the
result, and Claude's audit confirms it. A probe that skips because a tool is missing is not a pass. Before a push:

```bash
python3 scripts/history_test.py verify
python3 -m unittest discover -s tools/polycc_profiles -p "test_*.py" -t tools/polycc_profiles -v
```

## Open goals, in order

Checked against `tools/polycc_profiles/` and `.github/workflows/` on 2027-01-02. Each tool has its own unit tests; keep
them, and add the CI steps to `.github/workflows/linux-corpus-replay.yml` unless a row says otherwise. Pin every download
by version and SHA-256, and never run a downloaded project's build scripts outside a throwaway runner.

### 1. `PCC-ENT-01` replay on real projects

The replay is tested on a synthetic slice only. The workflow already clones zlib and curl, but by branch, not by commit.
1. Write a pin list (project, commit, SHA-256 of the archive) for SQLite, curl, zlib and a freestanding Linux slice.
2. Produce each `compile_commands.json` (CMake export, or `bear`) inside the runner.
3. Run `compile_commands_replay.py` on each (`--profiles` picks profiles; `--dry-run` only validates the file).
4. Keep the SARIF files and a table of errors the reference compiler reports and the profile misses.

Check: zero missed hard errors; a planted compile error in one file is reported; a changed pin fails the job.

### 2. `PCC-ENT-08` benchmark with the real tools

Measured on Windows with the driver, Clang and GCC. Missing: `ftlc`, `cl` and Linux.
1. `python3 tools/polycc_profiles/bench_pcc_ent08.py --synthetic-only --json-out r.json` first, to check the setup.
2. Run with `--ftlc-path` on a computer that has `ftlc` (dev check only), from a Visual Studio prompt for `cl`, then on Linux.
3. Use `--warm-runs 5`; report cold and warm separately and update `docs/BENCHMARK-PCC-ENT-08.md` with `--write-doc`.

Check: the report names the computer, tool versions and commit; no figure is copied from another run.

### 3. `PCC-ENT-05` WebAssembly with real validators

1. Install `wabt` (for `wasm-validate`) and a pinned `wasmtime` release in the workflow.
2. Compile a small program to `wasm32`, then run `binary_and_debug_gates.py probe-wasm` on it, and `check-wasm32`.
3. Run it in `wasmtime` and compare the output with the native build.

Check: a truncated module turns the step red; a missing tool is a failure in CI, not a skip.

### 4. `PCC-ENT-06` debug information

1. Install `llvm` for `llvm-dwarfdump` and `llvm-pdbutil`.
2. For each cross compiler in `profiles/`, build one fixture with DWARF 4 and 5, run `probe-dwarf`, and compare line tables
   with the reference compiler.
3. Record the match percentage per profile; PDB checks (`check-codeview`) need a Windows runner.

Check: at least 99 %; a profile below that stays open with its number.

### 5. `PCC-ENT-14` long fuzzing

`fuzz_polycc_contracts.py` runs 5,000 seeded cases (`--iterations`, `--seed`); it is not coverage guided.
1. Add harnesses with `atheris` (pinned with a hash) for the driver, the bridge and the compile database parser.
2. Run in a scheduled, time-boxed job that saves its corpus, until the total passes 10 million runs.
3. Turn every crash into a unit test before fixing it.

Check: the run count is read from the fuzzer's log, and a planted crash is found.

### 6. `PCC-ENT-15` signed provenance

`sbom_slsa_provenance.py` writes an unsigned statement. Signing needs the owner's yes first.
1. In `release.yml`, give only the signing job `id-token: write` and use a pinned attestation action.
2. Verify the result in a second job, and document the command a user runs.

Check: a changed file fails verification.

### 7. `PCC-ENT-04` Mach-O on a real Mac

Add a macOS job: build for `arm64` and `x86_64`, run `probe-macho` and `codesign --verify`. Check: a damaged header fails.

### 8. Promote one profile

After 1 to 7, take one profile through every gate in section 5 of the
[validation plan](../ENTERPRISE-VALIDATION-PLAN.md): replay, object format, debug information, SARIF against a pinned
schema, provenance, fuzzing, and warm check under 250 ms at the 95th percentile. A person approves the role change.
