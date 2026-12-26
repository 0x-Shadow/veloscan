# Architecture

## One-sentence idea

Human-planned steps + a fast Rust runner + a picker that only *chooses*
from the plan. The AI never writes commands and never touches the network.

## Flow

```mermaid
flowchart LR
    U["Operator<br/>target + scope confirm"] --> S["scan/<br/>parallel checks<br/>no AI"]
    S --> C["chain/<br/>rules connect findings"]
    C --> P["ai/<br/>picker: rules today, LLM later"]
    P -->|"step id only"| R["runner/<br/>catalogue-guarded"]
    R --> S
    C --> OUT["report/<br/>text + JSON, evidence attached"]
    R --> OUT
```

## Layers and folders

| Folder | Responsibility | May depend on |
|---|---|---|
| `src/scan/` | `tcp.rs` parallel connect checks; `http.rs` plain-HTTP header fetch; `checks.rs` headers → findings (pure) | std, `url`, `model` |
| `src/model.rs` | `Finding`, `Chain`, `ScanReport` — plain data contracts | `serde` |
| `src/chain/` | `rules.rs`: combinations of findings → risk chains + conclusions | `model` |
| `src/steps/` | `PlannedStep` catalogue in code; `steps/catalog.toml` is the human source | — |
| `src/ai/` | `NextStepPicker` trait + `RulePicker`. Future `LlmPicker` implements the same trait | `model`, `steps` |
| `src/runner/` | Resolves a step ID against the catalogue; refuses unknown IDs. Execution wiring is roadmap R1 | `steps`, `model` |
| `src/report/` | Text summary + JSON (`ScanReport` serialises directly) | `model` |
| `src/cli.rs`, `src/config.rs`, `src/main.rs` | Argument parsing, defaults, wiring, authorisation gate | all |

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

## Speed model

- Parallelism: scoped threads (v0.1); Tokio async when checks grow (S2).
- Per-request timeout: 3s default; hard overall budget per scan.
- The network decides wall-clock; Rust removes *our* overhead
  (startup ~ms, tiny memory, one static binary).
- Target: lab <30s, external authorised site <60s, p50. Measured, not claimed.

## Guardrails built into the design

1. `--i-am-authorised` gate refuses to start without confirmation.
2. Scope = the single target URL in v0.1; multi-host scope is roadmap S4
   and must be an explicit allow-list, re-checked before every step.
3. Catalogue-only execution: unknown step IDs are refused.
4. Evidence mandatory: no finding without observed proof text.
5. Quiet mode (roadmap Q1): rate limits, jitter, stop-on-429 — politeness
   for authorised work, plus an honest `User-Agent` by default.
