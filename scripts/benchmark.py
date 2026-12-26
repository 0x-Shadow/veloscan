#!/usr/bin/env python3
"""Veloscan L1 benchmark: repeatable lab scans with honest metrics.

Starts scripts/lab_server.py (/bad and /good fixtures), runs the Veloscan
binary N times per target with an isolated temp memory DB, and records:
elapsed (report + wall), findings by severity, false positives on /good,
missed detections on /bad, brief tokens, peak child RSS where available.

Usage:
  python scripts/benchmark.py [--bin target/release/veloscan] [--runs 5]
                              [--workers 10] [--out bench/results.json]
Exits non-zero in strict mode if /good produces low+ findings or /bad
misses expected header findings. No third-party targets are ever scanned.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RISK_SEVS = {"low", "medium", "high", "critical"}


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round(pct / 100 * len(ordered)) - 1))
    return ordered[idx]


def peak_rss_mb():
    try:
        import resource

        rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        # Linux reports KB; macOS reports bytes.
        return round(rss_kb / 1024, 1) if sys.platform.startswith("linux") else round(rss_kb / (1024 * 1024), 1)
    except Exception:
        return None


def run_one(binary, target, memory, workers):
    cmd = [
        binary, "scan", target,
        "--i-am-authorised", "--workers", str(workers), "--rounds", "1",
        "--memory", memory, "--json",
    ]
    started = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    wall_ms = round((time.perf_counter() - started) * 1000)
    if proc.returncode != 0:
        raise RuntimeError(f"veloscan failed rc={proc.returncode}: {proc.stderr[-500:]}")
    report = json.loads(proc.stdout)
    kinds = [f["kind"] for f in report["findings"]]
    return {
        "elapsed_ms": report["elapsed_ms"],
        "wall_ms": wall_ms,
        "findings": len(report["findings"]),
        "chains": len(report["chains"]),
        "risk_findings": sum(1 for f in report["findings"] if f["severity"] in RISK_SEVS),
        "missing_headers": kinds.count("missing_security_header"),
        "version_disclosure": kinds.count("server_version_disclosure"),
        "brief_tokens": report["llm_brief_tokens"],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="target/release/veloscan")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--out", default="bench/results.json")
    ap.add_argument("--no-strict", action="store_true")
    args = ap.parse_args()

    binary = str((ROOT / args.bin) if not os.path.isabs(args.bin) else Path(args.bin))
    if not Path(binary).exists():
        # cargo debug fallback name on Windows
        exe = binary + (".exe" if os.name == "nt" else "")
        if Path(exe).exists():
            binary = exe
        else:
            print(f"binary not found: {binary} (build first: cargo build --release)", file=sys.stderr)
            return 2

    port = free_port()
    server = subprocess.Popen(
        [sys.executable, str(ROOT / "scripts" / "lab_server.py"), str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    targets = {
        "bad": f"http://127.0.0.1:{port}/bad",
        "good": f"http://127.0.0.1:{port}/good",
    }
    results = {"generated_at": datetime.now(timezone.utc).isoformat(), "runs_per_target": args.runs, "workers": args.workers, "targets": {}}
    failures = []
    try:
        # wait until the lab answers
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                urllib.request.urlopen(targets["good"], timeout=2)
                break
            except Exception:
                time.sleep(0.2)

        for name, target in targets.items():
            runs = []
            for i in range(args.runs):
                with tempfile.TemporaryDirectory() as td:
                    runs.append(run_one(binary, target, str(Path(td) / "bench.db"), args.workers))
            elapsed = [r["elapsed_ms"] for r in runs]
            results["targets"][name] = {
                "runs": runs,
                "p50_ms": percentile(elapsed, 50),
                "p95_ms": percentile(elapsed, 95),
                "mean_ms": round(statistics.mean(elapsed), 1) if elapsed else None,
                "risk_findings_per_run": [r["risk_findings"] for r in runs],
                "brief_tokens_per_run": [r["brief_tokens"] for r in runs],
            }
            print(f"{name}: p50={results['targets'][name]['p50_ms']}ms p95={results['targets'][name]['p95_ms']}ms runs={elapsed}")

        bad = results["targets"]["bad"]["runs"]
        good = results["targets"]["good"]["runs"]
        if any(r["missing_headers"] < 4 for r in bad):
            failures.append("/bad missed expected missing-header findings")
        if any(r["risk_findings"] > 0 for r in good):
            failures.append("/good produced low+ findings (false positives)")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except Exception:
            server.kill()
    results["peak_child_rss_mb"] = peak_rss_mb()
    results["strict_failures"] = failures

    out_path = ROOT / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path}  peak_child_rss_mb={results['peak_child_rss_mb']}")
    if failures and not args.no_strict:
        print("STRICT FAIL:", "; ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
