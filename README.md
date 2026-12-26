# Veloscan

**Fast, planned, evidence-first web security scanning.**

Veloscan runs pre-planned deterministic checks in parallel (Rust, no AI in
the hot loop), connects findings into risk chains, and only then lets a
picker choose the next planned step. Every claim carries its proof.

> Authorised use only: local labs and targets you own or hold written
> permission to test. The CLI refuses to run without `--i-am-authorised`.

## Why this exists

LLM-agent pentesters are slow because an AI “thinks” before every action.
Veloscan inverts that: **code does the scanning in seconds; the AI (later)
reads the summary and picks the next job from a human-built menu.** It can
never invent commands — only choose planned steps with validated settings.

## Quick start

Requires a stable Rust toolchain (`rustup`).

```bash
cargo build --release

# lab target: any local HTTP server works
python -m http.server 8000 &          # Terminal 1
./target/release/veloscan scan http://127.0.0.1:8000 --i-am-authorised \
    --workers 10 --rounds 3 --json --out report.json   # Terminal 2
```

Windows: `cargo run -- scan http://127.0.0.1:8000 --i-am-authorised --workers 10`

Options that matter: `--workers N` (parallel targets/steps/probes; 10 fits
in 4 GB for builtin steps), `--memory data/veloscan.db` (persistent SQLite
memory: findings, graph, chains, dead ends), `--external` (optional
httpx/nuclei adapters), `--llm-endpoint <url> --llm-model <name>` (local
Ollama/Qwen or any OpenAI-compatible API; the model only ever sees the
compact brief — a few hundred tokens — and may only pick planned steps).

Docker lab (isolated target + worker, internal network only):
`docker compose -f deploy/docker-compose.lab.yml up --build` — see
`docs/ARCHITECTURE.md`.

## How it works

```
[scan]   parallel TCP + HTTP header checks, short timeouts, no AI
[chain]  deterministic rules connect findings into risk paths
[pick]   rule picker today (LLM picker later) chooses next planned step
[report] human summary + JSON; every finding has evidence
```

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
Status: [`docs/STATUS.md`](docs/STATUS.md) ·
Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md) ·
Learning notes (Obsidian): [`notes/00-Home.md`](notes/00-Home.md)

## Project layout

| Folder | What lives there |
|---|---|
| `src/scan/` | Fast deterministic checks (TCP, HTTP/HTTPS headers) + external tool adapters |
| `src/memory/` | Persistent SQLite memory: findings, graph nodes/edges, chains, dead ends |
| `src/chain/` | Finding → risk-chain rules |
| `src/steps/` + `steps/` | Planned-step catalogue (code + TOML source) |
| `src/ai/` | Compact LLM brief (token-light) + pickers (rules / LLM, same trait) |
| `src/runner/` | Executes picked steps in parallel (guarded, catalogue-only) |
| `src/orchestrator/` | Planner loop: scan → remember → brief → pick → run workers → conclude |
| `src/report/` | Text + JSON output (incl. the compact LLM brief + token estimate) |
| `deploy/` | Docker worker image + isolated lab compose (internal network, limits) |
| `docs/` | Architecture, status, roadmap, step-library rules |
| `notes/` | Obsidian learning vault (Greek, simple words) |
| `skills/` | Agent-skill playbooks for contributors |

## Status

v0.2.0: parallel scans (multi-target), persistent memory + graph,
deterministic chains, compact token-light LLM brief, rule/LLM pickers,
parallel planned-step execution, optional httpx/nuclei adapters, HTTPS
header checks, Docker lab. First benchmark (local lab target): ~2.1s for
the initial fast pass; full rounds with 10 workers run in seconds.
Measured on a local lab target: full planner loop (10 workers, 3 rounds)
≈4.4s, LLM brief ≈242 tokens, memory reused across runs. TOML catalogue
loading, graph pathfinding, approval UI, and the web interface are
roadmap items — see `docs/STATUS.md` for exactly what is done, pending,
and deliberately not built yet.

## License

MIT. External steps/tools must record source + license — see
`docs/STEP_LIBRARY.md`. No license on the source repo = do not import it.
