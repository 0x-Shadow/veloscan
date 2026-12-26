# Roadmap

Order matters: speed engine first, chain intelligence second, AI third,
pretty UI last. Each phase ships something demoable on its own.

## Phase S — Scan engine (fast, no AI)

- **S1 ✅** CLI skeleton, TCP ports, HTTP headers, JSON report (v0.1.0)
- **S2 ✅ (core)** HTTPS via rustls (headers evaluated, no redirects);
  parallelism via bounded scoped threads. Still open: Tokio async I/O,
  per-host deadline accounting, `elapsed_ms` p50 tracking in benchmarks
- **S3** Runtime catalogue: parse `steps/catalog.toml`, validate every row
  (unique IDs, known kinds, risk level), fail loud on bad rows
- **S4** Scope: explicit multi-host allow-list; every step re-checks its
  target against scope before running; scope violations are findings

## Phase C — Chains (the product brain)

- **C1 ✅** Two hand rules (hardening gaps, session-cookie path)
- **C2 🔨 (storage done, search open)** Finding graph persisted in memory
  (nodes/edges per scan, `src/memory/`); pathfinding that ranks chains by
  severity × confidence still to build; top-3 chains only, each with a
  one-sentence conclusion

## Phase R — Runner (planned steps actually execute)

- **R1 ✅** Each builtin catalogue ID wired to one fixed Rust function and
  executed in parallel by the orchestrator; external-tool steps wired to
  fixed adapters (httpx/nuclei) behind `--external`. Settings still come
  only from the parsed target URL, never from picker text
- **R2** Approval gate: `risk != safe` steps require operator confirmation
  (CLI prompt first, UI toggle later); decisions logged in the report

## Phase A — AI picker (still menu-only)

- **A1 ✅** `LlmPicker` behind `NextStepPicker`: sends only the compact
  brief (hard token cap), accepts back step IDs validated against the
  catalogue; any failure falls back to `RulePicker`. Per-step settings
  from the model are a later, separately-validated addition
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

- **L1** Scripted local targets (Juice Shop / DVWA / plain python server):
  record bugs found, false alarms, seconds, and (A1+) tokens per release
- **L2** Regression gate: a release that scores worse on the lab does not ship

## Definition of “instant”

Lab target p50 < 30s end-to-end. Authorised external site p50 < 60s.
No phase may regress these numbers without a written reason in STATUS.md.
