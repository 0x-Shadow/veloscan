# Status — done, not done, pending

Last updated: 2026-12-26 (v0.2.0). This page is the honest truth;
update it in the same commit as any code change.

## ✅ Done (v0.2.0; v0.1.0 items below it still stand)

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

## 🔨 In progress / next
- [ ] HTTPS header fetch via rustls (S2) — today https yields TCP results
      plus an explicit `https_pending` info finding

## ⏳ Pending (roadmap order)

- [ ] **S3** Load `steps/catalog.toml` at runtime instead of the code mirror
- [ ] **S4** Multi-host scope allow-list with per-step scope re-check
      (today: authorisation flag + explicit target URLs only)
- [ ] **C2** Graph chain search (pathfinding over the stored graph), scored
      rules — today: two hand rules + stored graph edges
- [ ] **R2** Approval gate for any step above `risk = safe` (all current
      steps are `safe`; no non-safe step may be enabled before this)
- [ ] **A2** AI-written plain-English conclusion from finished chains
      (read-only; cannot create findings or steps)
- [ ] **Q1** Quiet mode: rate limit + jitter + stop-on-429 + honest UA toggle
- [ ] **U1** Minimal web UI (Axum, embedded page): target form, live results,
      chain map picture, executive (hide-detail) view
- [ ] **L1** Lab benchmark suite (Juice Shop/DVWA locally): bugs found,
      false alarms, seconds, cost — the scoreboard every release must beat
- [ ] **CI workflow on GitHub**: `.github/workflows/ci.yml` exists locally;
      push needs `gh auth refresh -h github.com -s workflow` (one-time)

## 🚫 Deliberately not built (yet, maybe never)

- AI writing or modifying code/commands at scan time (unsafe, unpredictable)
- Credential attacks, exploitation payloads, evasion against third parties
- Scanning anything without the authorisation flag + a real scope
- A giant framework before the CLI is fast: CLI → JSON → UI, in that order

## Known limitations of v0.2 (honest list)

- HTTPS headers work, but there is no certificate detail check yet
  (expiry/chain) — `check_tls_config` proves reachability + headers only
- No crawl, subdomains, browser, or authenticated testing yet
- Chain rules are two hand-written rules over a stored graph; no
  pathfinding/search (C2) yet
- Catalogue is still mirrored in code; TOML runtime loading is S3
- Docker lab isolates worker+target; a dedicated egress-proxy service
  for internet targets and VM workers are not built yet
- LLM picker validates step IDs only; per-step settings from the model
  are not accepted yet (by design — validated settings come next, S4/R2)
- External adapters need the operator to install httpx/nuclei; they are
  absent from the Docker worker image by default
