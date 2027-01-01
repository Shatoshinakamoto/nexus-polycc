# nexus-polycc Wave 3 v2: 656-Repo 20+-Per-Compiler Dual-Compiler Parity

- Run ID: `2027-01-01_093709Z_corpus-wave3-20per_b3c0997`
- Date (UTC): `2027-01-01T09:37:09.286152+00:00`
- Area: `corpus-wave3-20per`
- Commit: `b3c0997` (`master`)
- Record type: **captured**
- Verdict: **`pass`** (exit `0`, `15.654s`)
- Counts: passed=`34` failed=`9` skipped=`0`

## Summary
Rerun after fixing polycc_driver.normalize_sarif posixpath.normpath for relative #include paths (caught on skypjack/entt); clang vs gcc + clang++ + SARIF 2.1.0

## Files
- `command.txt` — exact argv
- `environment.md` — OS, arch, Python, CPU count
- `results/summary.txt` — machine-readable verdict & duration
- `logs/output.log` — scrubbed stdout/stderr
- `manifest.json` — SHA-256 digests & chain link
