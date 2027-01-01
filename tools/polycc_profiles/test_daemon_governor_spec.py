#!/usr/bin/env python3
"""Unit tests for PCC-ENT-16 (daemon_governor_spec.py)."""
from __future__ import annotations

import unittest

from daemon_governor_spec import (
    MIN_FREE_OS_RAM_MIB,
    DaemonEntry,
    evict_lru_daemons,
    mg1_expected_wait_sec,
    nvme_cas_tbw_budget_days,
)


class TestDaemonGovernorSpec(unittest.TestCase):
    def test_mg1_wait_and_rho_bound(self) -> None:
        wq = mg1_expected_wait_sec(arrival_rate_rps=2.0, mean_service_sec=0.25, c_s_sq=1.5)
        self.assertAlmostEqual(wq, (0.5 * 0.25 * 2.5) / (2.0 * 0.5), places=6)
        with self.assertRaises(ValueError):
            mg1_expected_wait_sec(arrival_rate_rps=4.0, mean_service_sec=0.25, c_s_sq=1.0)

    def test_lru_eviction_restores_min_free_ram(self) -> None:
        daemons = [
            DaemonEntry("clangd", 400, 10),
            DaemonEntry("rust-analyzer", 600, 5),
            DaemonEntry("gopls", 300, 20),
        ]
        rem, evicted = evict_lru_daemons(daemons, free_os_ram_mib=500)
        self.assertEqual([d.name for d in evicted], ["rust-analyzer"])
        self.assertEqual(len(rem), 2)
        self.assertGreaterEqual(500 + sum(d.rss_mib for d in evicted), MIN_FREE_OS_RAM_MIB)

    def test_nvme_tbw_budget(self) -> None:
        days = nvme_cas_tbw_budget_days(rated_tbw=600.0, waf=1.2, daily_uncompressed_write_gib=100.0)
        self.assertGreater(days, 4000.0)


if __name__ == "__main__":
    unittest.main()
