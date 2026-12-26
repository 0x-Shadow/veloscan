# Status — done, not done, pending

Last updated: 2026-12-26 (v0.1.0 scaffold). This page is the honest truth;
update it in the same commit as any code change.

## ✅ Done (v0.1.0)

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

## 🔨 In progress / next
- [ ] HTTPS header fetch via rustls (S2) — today https yields TCP results
      plus an explicit `https_pending` info finding

## ⏳ Pending (roadmap order)

- [ ] **S2** HTTPS (rustls) + Tokio async checks, semaphore-bounded
- [ ] **S3** Load `steps/catalog.toml` at runtime instead of the code mirror
- [ ] **S4** Multi-host scope allow-list with per-step scope re-check
- [ ] **C2** Graph chain search (pathfinding over assets/findings), scored rules
- [ ] **R1** Runner executes steps (fixed Rust functions per step ID)
- [ ] **R2** Approval gate for any step above `risk = safe`
- [ ] **A1** LLM picker (OpenAI-compatible/Ollama) behind the same trait —
      returns step ID + validated settings only; rule picker remains fallback
- [ ] **A2** AI-written plain-English conclusion from finished chains
- [ ] **Q1** Quiet mode: rate limit + jitter + stop-on-429 + honest UA toggle
- [ ] **U1** Minimal web UI (Axum, embedded page): target form, live results,
      chain map picture, executive (hide-detail) view
- [ ] **L1** Lab benchmark suite (Juice Shop/DVWA locally): bugs found,
      false alarms, seconds, cost — the scoreboard every release must beat

## 🚫 Deliberately not built (yet, maybe never)

- AI writing or modifying code/commands at scan time (unsafe, unpredictable)
- Credential attacks, exploitation payloads, evasion against third parties
- Scanning anything without the authorisation flag + a real scope
- A giant framework before the CLI is fast: CLI → JSON → UI, in that order

## Known limitations of v0.1 (honest list)

- HTTP only for header checks; HTTPS header checks pending S2
- Single URL target; no crawl, no subdomains, no browser
- Chain rules are two hand-written rules, not graph search
- Runner describes the next step but does not execute it yet (R1)
- Port list is fixed common ports, no service fingerprinting yet
