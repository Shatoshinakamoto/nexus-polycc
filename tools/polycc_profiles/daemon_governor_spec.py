#!/usr/bin/env python3
"""PCC-ENT-16: Daemon Governor & Uncompressed-Local-NVMe-CAS TBW Spec.

Encodes Black-Hole v7.1 §4.3-4.4:
  - M/G/1 queueing model with service-time squared coefficient of variation c_s^2
    and utilization bound rho < 0.8.
  - MIN_FREE_OS_RAM_MIB = 1024 guard before spawning/retaining daemons.
  - LRU daemon eviction when free RAM drops below budget.
  - Uncompressed local NVMe CAS TBW budget calculator.
"""
from __future__ import annotations

from dataclasses import dataclass

MIN_FREE_OS_RAM_MIB: int = 1024
MAX_RHO_UTILIZATION: float = 0.8


@dataclass(frozen=True)
class DaemonEntry:
    name: str
    rss_mib: int
    last_used_epoch: int


def mg1_utilization(arrival_rate_rps: float, mean_service_sec: float) -> float:
    if arrival_rate_rps < 0 or mean_service_sec <= 0:
        raise ValueError("arrival_rate_rps must be >= 0 and mean_service_sec > 0")
    return arrival_rate_rps * mean_service_sec


def mg1_expected_wait_sec(arrival_rate_rps: float, mean_service_sec: float, c_s_sq: float) -> float:
    """Pollaczek-Khinchine M/G/1 mean queueing wait time W_q."""
    if c_s_sq < 0:
        raise ValueError("c_s_sq must be >= 0")
    rho = mg1_utilization(arrival_rate_rps, mean_service_sec)
    if rho >= MAX_RHO_UTILIZATION:
        raise ValueError(f"Utilization rho={rho:.3f} exceeds safe bound {MAX_RHO_UTILIZATION}")
    return (rho * mean_service_sec * (1.0 + c_s_sq)) / (2.0 * (1.0 - rho))


def evict_lru_daemons(daemons: list[DaemonEntry], free_os_ram_mib: int) -> tuple[list[DaemonEntry], list[DaemonEntry]]:
    """Evict least-recently-used daemons until free_os_ram_mib >= MIN_FREE_OS_RAM_MIB."""
    remaining = sorted(daemons, key=lambda d: d.last_used_epoch)
    evicted: list[DaemonEntry] = []
    cur_free = free_os_ram_mib
    while cur_free < MIN_FREE_OS_RAM_MIB and remaining:
        victim = remaining.pop(0)
        evicted.append(victim)
        cur_free += victim.rss_mib
    return remaining, evicted


def nvme_cas_tbw_budget_days(
    rated_tbw: float,
    waf: float,
    daily_uncompressed_write_gib: float,
    reserve_fraction: float = 0.2,
) -> float:
    """Return days until rated TBW * (1 - reserve_fraction) is consumed."""
    if rated_tbw <= 0 or waf < 1.0 or daily_uncompressed_write_gib <= 0 or not (0.0 <= reserve_fraction < 1.0):
        raise ValueError("Invalid NVMe TBW parameters")
    usable_gib = rated_tbw * 1024.0 * (1.0 - reserve_fraction)
    daily_nand_gib = daily_uncompressed_write_gib * waf
    return usable_gib / daily_nand_gib
