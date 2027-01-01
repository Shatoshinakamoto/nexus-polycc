# Upstream `rysana-os/ftlc` Sync Audit (`0.5.10 -> 0.6.1`)

- **Remote:** `upstream-ftlc` (`https://github.com/rysana-os/ftlc.git`, branch `master`)
- **Base commit:** `7233e2e`
- **Action:** Selectively ported `src/` and `ts/` from `upstream-ftlc/master` (`git checkout upstream-ftlc/master -- src/ ts/`).
- **Preserved local files (not overwritten):**
  - `readme.md` (lowercase, `nexus-polycc` branding)
  - `.github/workflows/release.yml` (gated)
  - `tools/polycc_profiles/brand_leak_gate.py`
  - `HistoryTest/`
- **Brand-leak gate:** `python tools/polycc_profiles/brand_leak_gate.py` -> `0` violations (`"ok": true`).
