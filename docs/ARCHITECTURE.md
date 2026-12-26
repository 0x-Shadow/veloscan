# Architecture

## One-sentence idea

Human-planned steps + a fast Rust runner + a picker that only *chooses*
from the plan. The AI never writes commands and never touches the network.

## Flow

```mermaid
flowchart LR
    U["Operator<br/>target + scope confirm"] --> O["orchestrator/<br/>planner loop, bounded parallelism"]
    O --> S["scan/<br/>parallel checks + adapters<br/>no AI"]
    S --> M["memory/<br/>SQLite: findings, graph,<br/>chains, dead ends"]
    M --> C["chain/<br/>rules connect findings"]
    C --> B["ai/brief<br/>compact coded summary<br/>~hundreds of tokens"]
    B --> P["ai/<br/>picker: rules or LLM<br/>step IDs only"]
    P -->|"step id only"| R["runner/<br/>parallel workers<br/>catalogue-guarded"]
    R --> S
    C --> OUT["report/<br/>text + JSON + brief,<br/>evidence attached"]
    R --> OUT
    M --> OUT
```

## Layers and folders

| Folder | Responsibility | May depend on |
|---|---|---|
| `src/scan/` | `tcp.rs` parallel connect checks; `http.rs` header fetch (std HTTP, rustls HTTPS); `checks.rs` headers → findings (pure); `adapters.rs` pinned external tools (httpx/nuclei JSON, hard timeouts) | std, `url`, `model`, `reqwest` (HTTPS only) |
| `src/memory/` | SQLite store (`rusqlite`, WAL + busy timeout): findings (deduped by fingerprint), graph nodes/edges, chains, step runs, dead ends, cross-scan summaries | `model` |
| `src/model.rs` | `Finding`, `Chain`, `ScanReport` (incl. `scan_id`, embedded compact brief + token estimate) — plain data contracts | `serde` |
| `src/chain/` | `rules.rs`: combinations of findings → risk chains + conclusions | `model` |
| `src/steps/` | `PlannedStep` catalogue in code (builtin + external-cli, source/license recorded); `steps/catalog.toml` is the human source | — |
| `src/ai/` | `brief.rs` renders the token-light coded brief (counts first, top findings, truncated evidence, menu, hard cap). `NextStepPicker` trait; `RulePicker` and `LlmPicker` (OpenAI-compatible HTTP, validated IDs only, rule fallback) | `model`, `steps`, `memory` (summary type), `reqwest` |
| `src/runner/` | Executes one catalogue step: fixed Rust functions (headers/ports/cookies/TLS) or fixed adapters; refuses unknown IDs; external tools only with `--external`, one at a time | `steps`, `model`, `scan`, `config` |
| `src/orchestrator/` | Planner loop: initial scan → record memory → rounds of brief→pick→parallel workers→merge→re-chain (bounded by `--rounds`); multi-target runs chunked by `--workers` | all of the above |
| `src/report/` | Text summary + JSON (`ScanReport` serialises directly, brief included) | `model` |
| `deploy/` | `Dockerfile.worker` (non-root runtime) + `docker-compose.lab.yml` (internal lab network, read-only, cap-dropped, CPU/RAM-limited) | — |
| `src/cli.rs`, `src/config.rs`, `src/main.rs` | Argument parsing (`--workers`, `--rounds`, `--memory`, `--external`, `--llm-*`), defaults, wiring, authorisation gate | all |

Dependency rule: **lower layers never call higher ones.** `scan` does not
know chains exist; `ai` does not know HTTP exists. `main.rs` wires them.

## Data contracts

- **Finding** — `kind`, `asset`, `severity`, `evidence` (mandatory),
  `confidence`. Exploratory prose cannot become a finding without evidence.
- **Chain** — ordered finding kinds + one plain-English conclusion.
  Built by deterministic rules, never by the LLM (the LLM may *explain*
  a chain, not invent one).
- **PlannedStep** — `id`, `needs` (finding kinds), `time_s`, `risk`
  (`safe` = passive/read-only), `description`. More risk than `safe`
  must require explicit operator approval before it can run (roadmap R2).

## The picker contract (important)

The picker — rule-based today, LLM later — returns **one catalogue step
ID**. Settings may be filled only from validated, already-discovered
values (assets, endpoints). It never returns shell text, URLs outside
scope, or code. Unknown IDs are refused by the runner. If the LLM is
down, the rule picker still works: the scan never depends on AI uptime.

## Scope, jobs, graph (v0.3)

- **Scope (`src/scope.rs`)** — one central policy built from the
  operator's target origins. HTTP fetch, TCP probes, external adapters
  and the runner all validate against it; redirects are never followed.
  Open hardening item: re-checking resolved IPs at dial time.
- **Jobs vs steps** — a catalogue *step* is a plan; a *job* is one
  execution of it. Every job records `job_id`, attempt, started/finished,
  status, output digest and error code in memory (`step_runs`).
- **Typed graph (`src/graph/`)** — edges carry `status`
  (observed/inferred/hypothesis/validated), their own confidence
  (separate from finding confidence), and an evidence fingerprint.
  Pathfinding is bounded DFS (depth ≤5, no cycles) over SQLite adjacency;
  path confidence = product of edge confidences × status penalties
  (inferred ×0.85, hypothesis ×0.55) × length penalty; top-3 become
  labelled hypothesis chains. Weights are initial estimates to tune
  against the benchmark corpus — never presented as proven.
- **Runtime catalogue (S3)** — `steps/catalog.toml` parsed and validated
  at startup (unique IDs, kinds, risk levels, contract/step versions,
  timeouts, output caps, optional binary SHA-256 pin). Embedded mirror
  is the fallback if the file is missing/invalid.
- **LLM providers (A1)** — one picker, three transports: OpenAI-compatible
  chat completions (OpenAI, gateways, LM Studio, vLLM), Ollama `/api/chat`
  (local Qwen/Hermes/Llama), Anthropic `/v1/messages`. Keys come from
  environment variables only. The model receives only the compact brief
  and its step IDs are validated against the loaded catalogue; any
  failure falls back to the deterministic rule picker.

## Benchmark (L1)

`scripts/benchmark.py` drives `scripts/lab_server.py` fixtures
(`/bad` must be caught, `/good` must stay clean) and records p50/p95
elapsed, wall time, findings, brief tokens, and peak child RSS where
the platform exposes it. It runs in CI on every push (3 runs) and its
results.json is uploaded as a CI artifact; local full runs use 5.
Current local numbers live in `bench/results.json` and `docs/STATUS.md`.

## Speed model

- Parallelism everywhere, bounded by `--workers`: port probes, step
  workers, and whole targets all run in scoped-thread chunks. Builtin
  steps are a few MB each — **10 workers fit in 4 GB RAM**; external
  tool processes (hundreds of MB each) run **one at a time**, only with
  `--external`, under a hard kill-timeout.
- Per-request timeout: 3s default; external tools: 20s hard cap.
- LLM cost is capped by construction: the model only receives the
  compact brief (coded counts, top findings, truncated evidence,
  hard 2400-char cap ≈ hundreds of tokens), never raw tool output.
- The network decides wall-clock; Rust removes *our* overhead
  (startup ~ms, tiny memory, one binary).
- Target: lab <30s, external authorised site <60s, p50. Measured, not claimed.

## Docker isolation (deploy/)

`deploy/docker-compose.lab.yml` runs the worker binary (non-root,
read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, CPU/RAM limits,
tmpfs scratch) and a disposable lab target on an **internal-only**
network — no internet egress, no LAN reachability, the target’s only
host door is a loopback-bound port for the operator. Memory lives in a
named volume (`/data/veloscan.db`). This is containment for lab work;
running untrusted third-party tool code at scale should move workers
into VMs (see ROADMAP). The worker container holds no DB credentials
beyond its own volume and receives only the target URL as settings.

## Guardrails built into the design

1. `--i-am-authorised` gate refuses to start without confirmation.
2. Scope = the single target URL in v0.1; multi-host scope is roadmap S4
   and must be an explicit allow-list, re-checked before every step.
3. Catalogue-only execution: unknown step IDs are refused.
4. Evidence mandatory: no finding without observed proof text.
5. Quiet mode (roadmap Q1): rate limits, jitter, stop-on-429 — politeness
   for authorised work, plus an honest `User-Agent` by default.
