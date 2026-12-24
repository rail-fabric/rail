#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0

"""B11 benchmark harness for rail-gate.

Builds a synthetic repository with 1,000 changed files, a ~10 MiB ledger and
100 entries, then measures cold-process verification latency and peak RSS.
No network access is used.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LEDGER_HEADER = (
    "# Rail Gate Ledger\n\n"
    "Ledger-Version: 1\n"
    "Hash-Algorithm: SHA-256\n"
    "Chain-Rule: Each entry's Hash is SHA-256 of the exact UTF-8 LF bytes from its `##` heading through its `- Prev:` line inclusive. Append only. Genesis Prev is 64 zero hex digits.\n\n"
)
ZERO = "0" * 64


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def entry(kind: str, num: int, change_id: str, fields: list[tuple[str, str]], prev: str) -> tuple[str, str]:
    lines = [f"## {kind}-{num:04d} | 2026-12-23T12:00:00Z | {change_id}"]
    lines.extend(f"- {k}: {v}" for k, v in fields)
    lines.append(f"- Prev: sha256:{prev}")
    body = "\n".join(lines) + "\n"
    h = sha256(body.encode("utf-8"))
    return body + f"- Hash: sha256:{h}\n", h


def run_git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    e = os.environ.copy()
    e.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "bench",
        "GIT_AUTHOR_EMAIL": "bench@example.invalid",
        "GIT_COMMITTER_NAME": "bench",
        "GIT_COMMITTER_EMAIL": "bench@example.invalid",
        "LC_ALL": "C",
    })
    if env:
        e.update(env)
    out = subprocess.run(["git", "-C", str(repo), *args], env=e, check=True, capture_output=True, text=True)
    return out.stdout.strip()


def make_ledger_pair(num: int, change_id: str, prev: str, pad: str, spec0: str, spec1: str, manifest_hash: str | None = None) -> tuple[str, str]:
    gate_fields = [
        ("Files", "benchmark change"),
        ("Invariants", "I1, I2, I3, I4, I5"),
        ("G1 research", "bench " + pad),
        ("G2 attacks", "bench"),
        ("G2 failures", "bench"),
        ("G3 spec", f"SPEC-001 sha256:{spec1} FROZEN; parent SPEC-000 sha256:{spec0} FROZEN"),
        ("G4 plan", "bench"),
        ("Verdict", "PASS"),
    ]
    if manifest_hash is not None:
        gate_fields.append(("Change-Manifest-SHA256", manifest_hash))
    gate, gh = entry("GATE", num, change_id, gate_fields, prev)
    result_fields = [
        ("Commands", "bench"),
        ("Exit-Codes", "0 (all)"),
        ("Key-Numbers", "bench"),
        ("Artifacts", "specs/SPEC-000.md, specs/SPEC-001.md"),
        ("Evidence", "static, hash, adversarial"),
        ("GATE-" + f"{num:04d}" + "-SHA256", "sha256:" + gh),
    ]
    result, rh = entry("RESULT", num, change_id, result_fields, gh)
    return gate + result, rh


def manifest_bytes(base: str, change_id: str, gate: str, files: list[tuple[str, str, str]], specs: list[tuple[str, str, str]]) -> bytes:
    obj = {
        "base_commit": base,
        "change_id": change_id,
        "files": [{"mode": m, "path": p, "sha256": h} for p, m, h in sorted(files)],
        "gate": gate,
        "specs": [{"id": i, "sha256": h, "status": s} for i, h, s in sorted(specs)],
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_repo(root: Path) -> tuple[Path, str, str]:
    repo = root / "repo"
    repo.mkdir()
    run_git(repo, "init", "-b", "main")
    run_git(repo, "config", "user.name", "bench")
    run_git(repo, "config", "user.email", "bench@example.invalid")
    run_git(repo, "config", "core.autocrlf", "false")
    spec0 = "# SPEC-000\n\n- **Status:** FROZEN\n\nBench spec.\n"
    spec1 = "# SPEC-001\n\n- **Status:** FROZEN\n\nBench gate spec.\n"
    (repo / "specs").mkdir()
    (repo / "specs/SPEC-000.md").write_text(spec0, encoding="utf-8", newline="\n")
    (repo / "specs/SPEC-001.md").write_text(spec1, encoding="utf-8", newline="\n")
    h0, h1 = sha256(spec0.encode()), sha256(spec1.encode())
    pad = "x" * 200_000
    ledger = LEDGER_HEADER
    prev = ZERO
    for n in range(1, 50):
        pair, prev = make_ledger_pair(n, f"RAIL-BENCH-{n:04d}", prev, pad, h0, h1)
        ledger += pair
    (repo / "specs/gates").mkdir(parents=True)
    (repo / "specs/gates/LEDGER.md").write_text(ledger, encoding="utf-8", newline="\n")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-m", "base")
    base = run_git(repo, "rev-parse", "HEAD")
    files = []
    for i in range(1000):
        rel = f"src/f{i:04d}.txt"
        content = f"rail benchmark file {i:04d}\n".encode()
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        files.append((rel, "100644", sha256(content)))
    mb = manifest_bytes(base, "RAIL-BENCH-0050", "GATE-0050", files, [("SPEC-000", h0, "FROZEN"), ("SPEC-001", h1, "FROZEN")])
    mh = sha256(mb)
    pair, prev = make_ledger_pair(50, "RAIL-BENCH-0050", prev, pad, h0, h1, mh)
    ledger += pair
    (repo / "specs/gates/LEDGER.md").write_text(ledger, encoding="utf-8", newline="\n")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-m", "bench\n\nRail-Change: RAIL-BENCH-0050\nRail-Gate: GATE-0050\n")
    head = run_git(repo, "rev-parse", "HEAD")
    return repo, base, head


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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


def peak_rss_windows(pid: int) -> int:
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    k32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return 0
    try:
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        if not psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            return 0
        return int(pmc.PeakWorkingSetSize)
    finally:
        k32.CloseHandle(h)


def run_once(cmd: list[str]) -> tuple[float, int, str]:
    start = time.perf_counter()
    if os.name == "nt":
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        peak = 0
        while proc.poll() is None:
            peak = max(peak, peak_rss_windows(proc.pid))
            time.sleep(0.001)
        out, err = proc.communicate()
        elapsed = (time.perf_counter() - start) * 1000
        if proc.returncode != 0:
            raise SystemExit(f"verify failed rc={proc.returncode}: {err}\n{out}")
        return elapsed, peak, out
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = (time.perf_counter() - start) * 1000
    if proc.returncode != 0:
        raise SystemExit(f"verify failed rc={proc.returncode}: {proc.stderr}\n{proc.stdout}")
    import resource
    peak = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss) * 1024
    return elapsed, peak, proc.stdout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(Path(__file__).resolve().parents[1] / "rail-gate"))
    ap.add_argument("--iterations", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    binary = str(Path(args.binary).resolve())
    with tempfile.TemporaryDirectory(prefix="rail-gate-bench-") as td:
        repo, base, head = build_repo(Path(td))
        ledger_size = (repo / "specs/gates/LEDGER.md").stat().st_size
        entries = (repo / "specs/gates/LEDGER.md").read_text(encoding="utf-8").count("\n## ")
        cmd = [binary, "verify", "--repo", str(repo), "--base", base, "--head", head, "--json"]
        warm, peak0, out0 = run_once(cmd)
        times = []
        peaks = [peak0]
        outputs = {out0}
        for _ in range(args.iterations):
            ms, peak, out = run_once(cmd)
            times.append(ms)
            peaks.append(peak)
            outputs.add(out)
        times.sort()
        p50 = statistics.median(times)
        p99 = times[min(len(times) - 1, int(0.99 * (len(times) - 1)))]
        result = {
            "iterations": args.iterations,
            "files_changed": 1000,
            "ledger_bytes": ledger_size,
            "ledger_entries": entries,
            "p50_ms": round(p50, 2),
            "p99_ms": round(p99, 2),
            "max_ms": round(max(times), 2),
            "peak_rss_bytes": max(peaks),
            "peak_rss_mib": round(max(peaks) / (1024 * 1024), 2),
            "deterministic_stdout": len(outputs) == 1,
            "verdict": json.loads(out0)["verdict"],
            "platform": platform.platform(),
        }
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            for k, v in result.items():
                print(f"{k}={v}")
        if result["p99_ms"] > 2000 or result["peak_rss_mib"] > 256 or not result["deterministic_stdout"] or result["verdict"] != "PASS":
            return 1
        return 0


if __name__ == "__main__":
    sys.exit(main())
