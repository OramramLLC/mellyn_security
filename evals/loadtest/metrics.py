"""Shared timing, percentile, RSS memory, and environment metadata helpers for `evals.loadtest`."""

from __future__ import annotations

import ctypes
import math
import os
import platform
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class LatencySummary:
    """Summary latency distribution in milliseconds."""

    count: int
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    mean_ms: float


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = min(len(sorted_vals) - 1, math.ceil(idx))
    frac = idx - lo
    return round(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]), 3)


def summarize_latencies(samples_ms: Sequence[float]) -> LatencySummary:
    """Compute min/p50/p95/p99/max/mean in milliseconds with linear interpolation."""
    if not samples_ms:
        return LatencySummary(count=0, min_ms=0.0, p50_ms=0.0, p95_ms=0.0, p99_ms=0.0, max_ms=0.0, mean_ms=0.0)
    ordered = sorted(float(x) for x in samples_ms)
    mean_val = sum(ordered) / len(ordered)
    return LatencySummary(
        count=len(ordered),
        min_ms=round(ordered[0], 3),
        p50_ms=_percentile(ordered, 50.0),
        p95_ms=_percentile(ordered, 95.0),
        p99_ms=_percentile(ordered, 99.0),
        max_ms=round(ordered[-1], 3),
        mean_ms=round(mean_val, 3),
    )


if sys.platform == "win32":

    class _ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("PageFaultCount", ctypes.c_uint32),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]


def current_rss_mb() -> float:
    """Return current/peak resident set size in MiB using OS stdlib/ctypes primitives."""
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetCurrentProcess()
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            get_mem = getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if get_mem is None:
                get_mem = ctypes.WinDLL("psapi").GetProcessMemoryInfo
            ok = get_mem(handle, ctypes.byref(counters), counters.cb)
            if ok:
                return round(counters.WorkingSetSize / (1024.0 * 1024.0), 2)
        except OSError:
            return 0.0
        return 0.0

    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
        return round(float(usage.ru_maxrss) / divisor, 2)
    except (ImportError, OSError):
        return 0.0


def host_environment_info() -> dict[str, Any]:
    """Capture host metadata and OS caveats for reproducible performance reporting."""
    plat = platform.platform()
    caveat = (
        "Windows NTFS/Defender scans and FlushFileBuffers make per-entry os.fsync() significantly slower than "
        "Linux ext4/XFS NVMe containers; treat Windows durable numbers as a conservative upper bound."
        if sys.platform == "win32"
        else "Measured on POSIX; containerized deployments should also verify disk IOPS on target volume."
    )
    return {
        "timestamp_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": plat,
        "sys_platform": sys.platform,
        "python_version": platform.python_version(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count() or 1,
        "caveat": caveat,
    }
