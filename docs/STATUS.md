# Status — done, not done, pending

Last updated: 2026-12-26 (v0.3.0). This page is the honest truth;
update it in the same commit as any code change.

## ✅ Done (v0.3.0; earlier items below still stand)

- [x] Separate repo `veloscan`, folder-per-responsibility layout
- [x] CLI: `veloscan scan <url> --i-am-authorised [--json] [--out file] [--timeout N]`
- [x] Authorisation gate: refuses to run without the flag
- [x] Parallel TCP connect checks on a common port set (scoped threads)
- [x] Plain-HTTP header fetch + deterministic checks:
      missing security headers, server/version disclosure, cookie flags
- [x] Findings always carry evidence text + confidence
- [x] Chain rules v1: hardening-gap chain, session-cookie chain
- [x] Planned-step catalogue (code mirror + `steps/catalog.toml` source)
- [x] Rule-based next-step picker behind a trait (LLM later, same seam)
- [x] Runner refuses unknown step IDs; describes the picked step
- [x] Text + JSON reports (`elapsed_ms`, open ports, findings, chains, next step)
- [x] Unit tests for checks, chain rules, catalogue, picker
- [x] CI: fmt, clippy `-D warnings`, tests, release build
- [x] Docs: architecture, roadmap, step-library rules, lab targets
- [x] Obsidian learning notes (Greek) in `notes/`
- [x] Agent-skill playbooks in `skills/`
- [x] First benchmark (2026-12-26): local `python -m http.server` lab target
      scanned in ~2.1s → 7 findings (5 missing headers, version disclosure,
      port 8000), 1 chain, next step `recheck_security_headers`
- [x] Persistent memory (SQLite): findings deduped by fingerprint, graph
      nodes/edges, chains, step runs, dead ends, cross-scan summaries (`src/memory/`)
- [x] Token-light LLM brief (`src/ai/brief.rs`): coded counts, top findings,
      truncated evidence, hard 2400-char cap, token estimate in every report
- [x] Orchestrator planner loop: scan → remember → brief → pick → parallel
      step workers → merge → re-chain, bounded `--rounds`; multi-target
      scans chunked by `--workers` (10 workers comfortable in 4 GB RAM)
- [x] Real step execution (R1): header recheck, cookie flags, port review,
      TLS/HTTPS fetch+eval run as parallel builtin workers
- [x] HTTPS header checks via rustls/reqwest, no redirects followed (S2 core)
- [x] LLM picker (`LlmPicker`, OpenAI-compatible HTTP): sends only the
      compact brief, accepts catalogue step IDs only, validated, with
      automatic fallback to the rule picker on any failure (A1)
- [x] External scanner adapters (`--external`): httpx + nuclei binaries,
      fixed argv, JSON/JSONL parsing, hard timeout+kill, sequential only
- [x] Docker lab: worker image (non-root) + internal-only compose network,
      read-only/cap-dropped/CPU+RAM-limited, memory in a named volume
      (written and reviewed; not executed on the dev box — no Docker there)
- [x] 9 unit tests (checks, chains, catalogue, pickers, brief cap, memory)
- [x] v0.2 benchmark (2026-12-26, same lab target): full planner loop with
      `--workers 10 --rounds 3` ≈ 4.4s, LLM brief = **242 tokens**; second
      run against the same memory file shows `scans=2` + recorded dead
      ends; two targets in parallel both finish in ~4.5s (not 2× serial)
- [x] GitHub CI live and passing (fmt, clippy `-D warnings`, tests, release
      build) — first green run 2026-12-26, 1m46s
- [x] Evidence v2: findings carry provenance + status; fingerprints
      normalised (volatile session/token values masked, stable across runs)
- [x] Central ScopePolicy (`src/scope.rs`): every HTTP/TCP/adapter/runner
      operation validated against operator-listed origins; no redirects
- [x] Job lifecycle: each execution records job_id, attempt, started/
      finished, output digest, error code (`StepRunRecord`)
- [x] Runtime catalogue (S3): `steps/catalog.toml` parsed + validated
      (unique IDs, kinds, risk, source+licence, contract/step versions,
      timeout and output caps; optional binary SHA-256 pin enforced)
- [x] Typed graph + pathfinding (C2 core): observed/inferred/hypothesis
      edges with confidences; bounded DFS, confidence decay + length
      penalty, top-3 evidence-linked chains merged into the conclusion
- [x] Multi-provider LLM pickers: `openai` (compatible gateways incl.
      vLLM/LM Studio), `ollama` (local Qwen/Hermes/…), `anthropic`;
      keys only via environment variables; catalogue-validated IDs only
- [x] L1 benchmark suite v1: `scripts/lab_server.py` (/good + /bad fixtures)
      + `scripts/benchmark.py` (p50/p95, false-positive strict gate,
      brief tokens, RSS where available); runs in CI on every push.
      Local result: bad p50 4.41s (6 risk findings), good p50 4.21s (0)
- [x] Landing page: `docs/index.html` (GitHub Pages source = docs/)

## 🔨 In progress / next
- [ ] HTTPS header fetch via rustls (S2) — today https yields TCP results
      plus an explicit `https_pending` info finding

## ⏳ Pending (roadmap order)

- [ ] **S4-hardening** DNS-resolution pinning: re-check resolved IPs at dial
      time (today: hostname/origin allow-list + no redirects)
- [ ] **R2** Approval gate for any step above `risk = safe` (all current
      steps are `safe`; no non-safe step may be enabled before this)
- [ ] **A2** AI-written plain-English conclusion from finished chains
      (read-only; cannot create findings or steps)
- [ ] **Q1** Quiet mode: rate limit + jitter + stop-on-429 + honest UA toggle
- [ ] **U1** Minimal web UI (Axum, embedded page): target form, live results,
      chain map picture, executive (hide-detail) view
- [ ] **L1-extended** Juice Shop/DVWA fixtures + RSS tracking on Windows;
      per-release comparison table in the repo

## 🚫 Deliberately not built (yet, maybe never)

- AI writing or modifying code/commands at scan time (unsafe, unpredictable)
- Credential attacks, exploitation payloads, evasion against third parties
- Scanning anything without the authorisation flag + a real scope
- A giant framework before the CLI is fast: CLI → JSON → UI, in that order

## Known limitations of v0.2 (honest list)

- HTTPS headers work, but there is no certificate detail check yet
  (expiry/chain) — `check_tls_config` proves reachability + headers only
- No crawl, subdomains, browser, or authenticated testing yet
- Chain rules are two hand-written rules plus bounded graph pathfinding
  over stored edges; scoring weights are initial estimates, not yet
  tuned against a large lab corpus
- Catalogue loads from TOML at runtime with embedded-mirror fallback;
  per-step settings from an LLM are not accepted yet (step IDs only)
- Docker lab isolates worker+target; a dedicated egress-proxy service
  for internet targets and VM workers are not built yet
- LLM picker validates step IDs only; per-step settings from the model
  are not accepted yet (by design — validated settings come next, S4/R2)
- External adapters need the operator to install httpx/nuclei; they are
  absent from the Docker worker image by default
