# Roadmap

Order matters: speed engine first, chain intelligence second, AI third,
pretty UI last. Each phase ships something demoable on its own.

## Phase S — Scan engine (fast, no AI)

- **S1 ✅** CLI skeleton, TCP ports, HTTP headers, JSON report (v0.1.0)
- **S2 ✅ (core)** HTTPS via rustls (headers evaluated, no redirects);
  parallelism via bounded scoped threads. Still open: Tokio async I/O,
  per-host deadline accounting, `elapsed_ms` p50 tracking in benchmarks
- **S3 ✅** Runtime catalogue: `steps/catalog.toml` parsed + validated
  (unique IDs, kinds, risk, contract/step versions, timeout/output caps,
  optional binary SHA-256 pin); embedded mirror as fallback
- **S4 🔨 (core done)** Central `ScopePolicy` from operator target origins;
  HTTP/TCP/adapters/runner all validate; redirects never followed.
  Still open: DNS-resolution pinning at dial time

## Phase C — Chains (the product brain)

- **C1 ✅** Two hand rules (hardening gaps, session-cookie path)
- **C2 ✅ (core)** Typed graph persisted in memory; bounded DFS pathfinding
  (depth ≤5, no cycles) ranking by impact × decayed confidence with
  length penalty; top-3 evidence-linked chains merged into conclusions.
  Still open: tuning weights against the L1 corpus

## Phase R — Runner (planned steps actually execute)

- **R1 ✅** Each builtin catalogue ID wired to one fixed Rust function and
  executed in parallel by the orchestrator; external-tool steps wired to
  fixed adapters (httpx/nuclei) behind `--external`. Settings still come
  only from the parsed target URL, never from picker text
- **R2** Approval gate: `risk != safe` steps require operator confirmation
  (CLI prompt first, UI toggle later); decisions logged in the report

## Phase A — AI picker (still menu-only)

- **A1 ✅** `LlmPicker` behind `NextStepPicker` for three provider shapes
  (OpenAI-compatible, Ollama local, Anthropic): sends only the compact
  brief (hard token cap), accepts back step IDs validated against the
  catalogue, keys via environment variables only; any failure falls back
  to `RulePicker`. Per-step settings from the model are a later,
  separately-validated addition
- **A2** Conclusion writer: explains finished chains in plain English.
  Read-only — it cannot create findings or steps
- **A3 (optional, later)** Local-model profiles (Ollama) for privacy mode

## Phase Q — Quiet / private modes

- **Q1** Rate limit + jitter + stop-on-429; cache DNS; honest UA default,
  optional lab UA for contract work
- **Q2** Private mode: local model only, evidence redaction (cookies,
  tokens), encrypted-at-rest report option

## Phase U — Web UI

- **U1** Axum + one embedded page: target + authorisation form, live
  progress, findings list, chain map (SVG), executive hide-detail view
- **U2** History: past scans stored in SQLite, diff view (“fixed since last run”)

## Phase L — Lab benchmark (proof it is getting stronger)

- **L1 ✅ (v1)** `scripts/lab_server.py` good/bad fixtures +
  `scripts/benchmark.py`: p50/p95, strict false-positive gate, brief
  tokens, RSS where available; runs in CI on every push, results uploaded
  as a CI artifact. Still open: Juice Shop/DVWA fixtures, Windows RSS
- **L2** Regression gate: a release that scores worse on the lab does not ship

## Definition of “instant”

Lab target p50 < 30s end-to-end. Authorised external site p50 < 60s.
No phase may regress these numbers without a written reason in STATUS.md.
