#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: AGPL-3.0-only

"""Cold-process B7 verification benchmark harness for rail-bench.

Runs `rail-bench verify` in a fresh process, captures its JSON report, wall
time, exit code, and peak resident set size, and prints one combined JSON
object. Used to evidence SPEC-000 budget B7 (offline verification p99 <= 10 ms
at 1M leaves, verifier memory <= 64 MiB).

Usage:
  python bench.py --binary <path-to-rail-bench> --dir <emitted-artifacts-dir>
                  [--iterations 5000]
"""

import argparse
import ctypes
import json
import os
import subprocess
import sys
import time


def peak_rss_bytes_windows(handle):
    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    psapi = ctypes.WinDLL("psapi")
    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(counters)
    if not psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(int(handle)), ctypes.byref(counters), counters.cb
    ):
        return None
    return int(counters.PeakWorkingSetSize)


def peak_rss_bytes_unix(pid):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        return None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--iterations", type=int, default=5000)
    args = ap.parse_args()

    cmd = [
        args.binary,
        "verify",
        "-dir",
        args.dir,
        "-iterations",
        str(args.iterations),
    ]
    start = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    peak = None
    if os.name == "nt":
        # Popen exposes the process handle as _handle on Windows. The peak
        # working-set counter is retained after process termination, so reading
        # it after wait() is reliable even for short-lived verifier runs.
        try:
            handle = proc._handle
        except AttributeError:
            handle = None
        stdout, stderr = proc.communicate()
        wall = time.perf_counter() - start
        if handle is not None:
            peak = peak_rss_bytes_windows(handle)
    else:
        while proc.poll() is None:
            rss = peak_rss_bytes_unix(proc.pid)
            if rss is not None and (peak is None or rss > peak):
                peak = rss
            time.sleep(0.001)
        stdout, stderr = proc.communicate()
        wall = time.perf_counter() - start

    try:
        report = json.loads(stdout.strip())
    except json.JSONDecodeError:
        report = None

    combined = {
        "command": cmd,
        "exit_code": proc.returncode,
        "wall_seconds": round(wall, 4),
        "peak_rss_bytes": peak,
        "peak_rss_mib": round(peak / (1024.0 * 1024.0), 2) if peak else None,
        "budget_b7_memory_64mib": (peak is not None and peak <= 64 * 1024 * 1024),
        "verify_report": report,
        "stderr": stderr.strip(),
    }
    print(json.dumps(combined, indent=2, sort_keys=True))
    if proc.returncode != 0 or report is None:
        return 1
    if not report.get("budget_b7", False):
        return 1
    if peak is None or peak > 64 * 1024 * 1024:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
