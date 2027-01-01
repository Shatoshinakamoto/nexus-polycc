# nexus-polycc Wave 3 AFTER: Parallel clang/gcc/clang++ Replay + Fast-Skip SARIF

- Run ID: `2027-01-01_093900Z_corpus-wave3-opt_f733b00`
- Date (UTC): `2027-01-01T09:39:00.837740+00:00`
- Area: `corpus-wave3-opt`
- Commit: `f733b00` (`master`)
- Record type: **captured**
- Verdict: **`pass`** (exit `0`, `4.770s`)
- Counts: passed=`34` failed=`9` skipped=`0`

## Summary
Parallelized 22 C + 21 C++17 checks (max_workers<=8) and added ':' fast-skip in normalize_sarif (BEFORE: 15.654s in 2027-01-01_093709Z_corpus-wave3-20per_b3c0997)

## Files
- `command.txt` — exact argv
- `environment.md` — OS, arch, Python, CPU count
- `results/summary.txt` — machine-readable verdict & duration
- `logs/output.log` — scrubbed stdout/stderr
- `manifest.json` — SHA-256 digests & chain link
