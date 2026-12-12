"""Explicit subprocess budgets derived from container CPU and memory limits."""

from __future__ import annotations

import os
from pathlib import Path


def _read(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def cpu_limit() -> int:
    count = os.cpu_count() or 1
    if hasattr(os, "sched_getaffinity"):
        count = min(count, len(os.sched_getaffinity(0)))
    quota = _read("/sys/fs/cgroup/cpu.max").split()
    if len(quota) == 2 and all(n.isdigit() for n in quota) and int(quota[1]) > 0:
        count = min(count, max(1, int(quota[0]) // int(quota[1])))
    else:
        quota = [_read("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
                 _read("/sys/fs/cgroup/cpu/cpu.cfs_period_us")]
        if all(n.isdigit() for n in quota) and int(quota[1]) > 0:
            count = min(count, max(1, int(quota[0]) // int(quota[1])))
    return max(1, count)


def memory_limit_mb() -> int:
    limits = []
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        value = _read(path)
        if value.isdigit() and 0 < int(value) < 1 << 60:
            limits.append(int(value) // (1024 * 1024))
    # Leave space for the agent, LSP and a light scanner.
    return min(limits) if limits else 8192


def codeql_flags() -> list[str]:
    threads = int(os.environ.get("APPSEC_CODEQL_THREADS", min(2, cpu_limit())))
    ram = int(os.environ.get("APPSEC_CODEQL_RAM_MB", max(1, memory_limit_mb() * 2 // 3)))
    if threads < 1 or ram < 1:
        raise ValueError("APPSEC_CODEQL_THREADS and APPSEC_CODEQL_RAM_MB must be positive; automatic 0 is forbidden")
    return [f"--threads={min(threads, cpu_limit())}", f"--ram={min(ram, max(1, memory_limit_mb() * 2 // 3))}"]


def snapshot() -> dict:
    peak = _read("/sys/fs/cgroup/memory.peak") or _read("/sys/fs/cgroup/memory/memory.max_usage_in_bytes")
    return {"cpu_limit": cpu_limit(), "memory_limit_mb": memory_limit_mb(),
            "container_peak_memory_bytes": int(peak) if peak.isdigit() else None,
            "codeql_flags": codeql_flags()}
