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

## Open goals

| Order | Row | Steps | Check |
|---|---|---|---|
| 1 | `PCC-ENT-01` | pin upstream SQLite, curl, zlib and a Linux kernel slice by version and hash; run `compile_commands_replay.py` on their compile databases in CI | no hard error of the reference compiler is missed |
| 2 | `PCC-ENT-08` | run the benchmark with the real `ftlc` binary, MSVC `cl` and on Linux | cold and warm times, same machine, archived |
| 3 | `PCC-ENT-05` | install `wasm-validate` and `wasmtime` in CI | `probe-wasm` runs them and fails on a broken module |
| 4 | `PCC-ENT-06` | line-table benchmark with each cross compiler | at least 99 % match, or the row stays open |
| 5 | `PCC-ENT-14` | coverage-guided fuzzing of the driver and parsers, 10 million runs or more | no crash or memory blow-up; corpus kept |
| 6 | `PCC-ENT-15` | sign provenance with the CI's short-lived identity | an outside verifier accepts it. Signing setup needs the owner's yes |
| 7 | `PCC-ENT-04` | `otool` and `codesign --verify` on a Mac | needs a Mac |
| 8 | profile promotion | after 1 to 6, take one profile through every gate of section 5 of the validation plan | all gates archived for that profile; a person approves the role change |
