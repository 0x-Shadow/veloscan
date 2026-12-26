---
name: veloscan-benchmark
description: Benchmark Veloscan speed and accuracy against local lab targets. Use when claiming a speed improvement, before any release tag, or when a change might regress scan time or finding quality.
---

# Veloscan benchmark

Veloscan sells one promise: fast, with proof. Claims need receipts —
the same rule we apply to scanned targets.

## Procedure

1. Start a local lab target (`examples/lab-target.md`, e.g.
   `python -m http.server 8000`).
2. Run 3 scans: `veloscan scan http://127.0.0.1:8000 --i-am-authorised --json`.
3. Record per run: `elapsed_ms`, findings count, chains count, next step.
4. Compare with the previous numbers in `docs/STATUS.md` / release notes.
5. Sanity-check findings by eye: every line must show real evidence.

## Targets (roadmap L1)

- p50 lab scan < 30s; authorised external site p50 < 60s
- Zero findings without evidence; zero scope violations
- After A1 (LLM picker): also record tokens + wall time of the AI call

## Red lines

- Never benchmark against third-party sites you do not own/have in scope.
- A regression (slower, more false alarms) blocks the release unless the
  trade-off is written down in `docs/STATUS.md` with a reason.
