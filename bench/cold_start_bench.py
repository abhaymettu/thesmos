#!/usr/bin/env python3
"""Measure N >= 100 real macOS /bin/sh -c cold-start invocations of `thesmos` via os.posix_spawn."""

import argparse
import json
import math
import os
import platform
import re
import resource
import shlex
import subprocess
import sys
import time
from pathlib import Path


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def measure_peak_rss_mib(shell_cmd: str) -> float:
    if sys.platform == "darwin":
        proc = subprocess.run(
            ["/usr/bin/time", "-l", "/bin/sh", "-c", shell_cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        match = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        if not match:
            return 0.0
        return round(int(match.group(1)) / (1024 * 1024), 3)

    if os.path.exists("/usr/bin/time"):
        proc = subprocess.run(
            ["/usr/bin/time", "-v", "/bin/sh", "-c", shell_cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
        if match:
            return round(int(match.group(1)) / 1024.0, 3)

    subprocess.run(
        ["/bin/sh", "-c", shell_cmd],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    rss_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return round(rss_kib / 1024.0, 3)


def bench_direct(argv: list[str], trials: int, warmup: int = 10) -> dict:
    probe = subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if probe.returncode != 0:
        raise RuntimeError(
            f"direct probe failed rc={probe.returncode}: stdout={probe.stdout!r} stderr={probe.stderr!r}"
        )

    devnull = os.open(os.devnull, os.O_WRONLY)
    file_actions = [
        (os.POSIX_SPAWN_DUP2, devnull, 1),
        (os.POSIX_SPAWN_DUP2, devnull, 2),
    ]
    samples_ms: list[float] = []
    try:
        for _ in range(warmup):
            pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=file_actions)
            _, status = os.waitpid(pid, 0)
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError(f"direct warmup failed status={status}")

        for _ in range(trials):
            t0 = time.perf_counter_ns()
            pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=file_actions)
            _, status = os.waitpid(pid, 0)
            t1 = time.perf_counter_ns()
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError(f"direct trial failed status={status}")
            samples_ms.append((t1 - t0) / 1_000_000.0)
    finally:
        os.close(devnull)

    sorted_ms = sorted(samples_ms)
    shell_cmd = "exec " + " ".join(shlex.quote(a) for a in argv)
    rss_mib = measure_peak_rss_mib(shell_cmd)
    p50 = round(percentile(sorted_ms, 50.0), 3)
    p95 = round(percentile(sorted_ms, 95.0), 3)
    p99 = round(percentile(sorted_ms, 99.0), 3)
    return {
        "argv": argv,
        "trials": trials,
        "warmup": warmup,
        "peak_rss_mib": rss_mib,
        "min_ms": round(sorted_ms[0], 3),
        "mean_ms": round(sum(sorted_ms) / len(sorted_ms), 3),
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "max_ms": round(sorted_ms[-1], 3),
        "gate_p99_le_5ms": p99 <= 5.0,
    }


def bench_command(shell_cmd: str, trials: int, warmup: int = 10) -> dict:
    probe = subprocess.run(
        ["/bin/sh", "-c", shell_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if probe.returncode != 0:
        raise RuntimeError(
            f"probe failed rc={probe.returncode}: stdout={probe.stdout!r} stderr={probe.stderr!r}"
        )

    devnull = os.open(os.devnull, os.O_WRONLY)
    file_actions = [
        (os.POSIX_SPAWN_DUP2, devnull, 1),
        (os.POSIX_SPAWN_DUP2, devnull, 2),
    ]
    samples_ms: list[float] = []
    try:
        for _ in range(warmup):
            pid = os.posix_spawn(
                "/bin/sh",
                ["/bin/sh", "-c", shell_cmd],
                os.environ,
                file_actions=file_actions,
            )
            _, status = os.waitpid(pid, 0)
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError(f"warmup failed status={status}")

        for _ in range(trials):
            t0 = time.perf_counter_ns()
            pid = os.posix_spawn(
                "/bin/sh",
                ["/bin/sh", "-c", shell_cmd],
                os.environ,
                file_actions=file_actions,
            )
            _, status = os.waitpid(pid, 0)
            t1 = time.perf_counter_ns()
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError(f"trial failed status={status}")
            samples_ms.append((t1 - t0) / 1_000_000.0)
    finally:
        os.close(devnull)

    sorted_ms = sorted(samples_ms)
    rss_mib = measure_peak_rss_mib(shell_cmd)
    p50 = round(percentile(sorted_ms, 50.0), 3)
    p95 = round(percentile(sorted_ms, 95.0), 3)
    p99 = round(percentile(sorted_ms, 99.0), 3)
    return {
        "command": shell_cmd,
        "trials": trials,
        "warmup": warmup,
        "peak_rss_mib": rss_mib,
        "min_ms": round(sorted_ms[0], 3),
        "mean_ms": round(sum(sorted_ms) / len(sorted_ms), 3),
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "max_ms": round(sorted_ms[-1], 3),
        "gate_p99_le_5ms": p99 <= 5.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--action", required=True, type=Path)
    parser.add_argument("--trials", type=int, default=200)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    size_bytes = os.path.getsize(args.bin)
    size_mib = round(size_bytes / (1024 * 1024), 3)

    q_bin = shlex.quote(str(args.bin))
    q_bundle = shlex.quote(str(args.bundle))
    q_action = shlex.quote(f"@{args.action}")

    cmd_null = "exec /usr/bin/true"
    cmd_check = f"exec {q_bin} policy check --bundle {q_bundle} --action {q_action}"
    cmd_describe = f"exec {q_bin} policy describe --bundle {q_bundle} --json"

    direct_null = bench_direct(["/usr/bin/true"], args.trials)
    direct_check = bench_direct(
        [str(args.bin), "policy", "check", "--bundle", str(args.bundle), "--action", f"@{args.action}"],
        args.trials,
    )
    direct_describe = bench_direct(
        [str(args.bin), "policy", "describe", "--bundle", str(args.bundle), "--json"],
        args.trials,
    )

    res_null = bench_command(cmd_null, args.trials)
    res_check = bench_command(cmd_check, args.trials)
    res_describe = bench_command(cmd_describe, args.trials)

    report = {
        "schema_version": "thesmos.cold_start_bench.v1",
        "platform": platform.platform(),
        "machine": platform.machine(),
        "spawn_method": "os.posix_spawn(direct) + os.posix_spawn(/bin/sh -c)",
        "binary_path": str(args.bin),
        "binary_size_bytes": size_bytes,
        "binary_size_mib": size_mib,
        "gate_binary_le_2mib": size_mib <= 2.0,
        "benchmarks": {
            "direct_null_baseline_true": direct_null,
            "direct_policy_check": direct_check,
            "direct_policy_describe": direct_describe,
            "shell_null_baseline_true": res_null,
            "shell_policy_check": res_check,
            "shell_policy_describe": res_describe,
        },
        "gate_passed": (
            direct_check["gate_p99_le_5ms"]
            and direct_describe["gate_p99_le_5ms"]
            and size_mib <= 2.0
        ),
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
