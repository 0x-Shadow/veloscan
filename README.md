# Veloscan

**Fast, planned, evidence-first web security scanning.**
*An evidence-first, AI-assisted web security scanner built in Rust.
Deterministic scanning. Intelligent investigation. Verifiable results.*

Veloscan runs pre-planned deterministic checks in parallel (Rust, no AI in
the hot loop), connects findings into risk chains, and only then lets a
picker choose the next planned step. Every claim carries its proof.

🌐 Landing page: `docs/index.html` (GitHub Pages → publish `docs/` on `main`)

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
httpx/nuclei adapters), `--catalog steps/catalog.toml` (planned-step
runtime catalogue).

LLM providers (keys via environment variables only, never argv):

```bash
# local Ollama (Qwen / Hermes / any local model)
veloscan scan http://127.0.0.1:8000 --i-am-authorised \
  --llm-provider ollama --llm-model qwen2.5:7b
# OpenAI-compatible (OpenAI, gateways, LM Studio, vLLM)
veloscan scan http://127.0.0.1:8000 --i-am-authorised \
  --llm-provider openai --llm-model gpt-4o-mini   # uses $OPENAI_API_KEY
# Anthropic
veloscan scan http://127.0.0.1:8000 --i-am-authorised \
  --llm-provider anthropic --llm-model claude-sonnet-4-5   # uses $ANTHROPIC_API_KEY
```

The model only ever sees the compact brief — a few hundred tokens — and
may only pick planned step IDs; rules take over instantly if it fails.

Docker lab (isolated target + worker, internal network only):
`docker compose -f deploy/docker-compose.lab.yml up --build` — see
`docs/ARCHITECTURE.md`.

## How it works

```
[scan]   parallel TCP + HTTP/HTTPS checks + optional tool adapters, no AI
[memory] SQLite: findings, typed graph, chains, job lifecycle, dead ends
[chain]  rules + bounded graph pathfinding → top-3 evidence-linked paths
[pick]   rule picker or LLM (brief-only, catalogue-validated step IDs)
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
| `src/graph/` | Typed graph + bounded pathfinding (top-3 paths, confidence decay) |
| `src/scope.rs` | Central scope policy — every network op validates against it |
| `src/steps/` + `steps/` | Planned-step catalogue (code + TOML source) |
| `src/ai/` | Compact LLM brief (token-light) + pickers (rules / LLM, same trait) |
| `src/runner/` | Executes picked steps in parallel (guarded, catalogue-only) |
| `src/orchestrator/` | Planner loop: scan → remember → brief → pick → run workers → conclude |
| `src/report/` | Text + JSON output (incl. the compact LLM brief + token estimate) |
| `deploy/` | Docker worker image + isolated lab compose (internal network, limits) |
| `docs/` | Architecture, status, roadmap, step-library rules, landing page (`index.html`) |
| `scripts/` + `bench/` | Lab server + reproducible benchmark suite (p50/p95, false positives, tokens) |
| `notes/` | Obsidian learning vault (Greek, simple words) |
| `skills/` | Agent-skill playbooks for contributors |

## Status

v0.3.0: everything in v0.2 plus evidence v2 (provenance, stable
fingerprints), central scope policy, job lifecycle tracking, runtime
TOML catalogue with manifest versions, typed graph + bounded pathfinding
(top-3 chains), multi-provider LLM pickers (OpenAI-compatible / Ollama /
Anthropic), L1 benchmark suite in CI, and the landing page.
Benchmark (local lab, 10 workers): bad fixture p50 4.41s with 6 risk
findings detected; hardened fixture p50 4.21s with 0 false positives;
LLM brief 82–443 tokens depending on findings. Approval gate, quiet
mode, and the full web dashboard remain roadmap items — see
`docs/STATUS.md` for exactly what is done, pending, and deliberately
not built yet.

## License

MIT. External steps/tools must record source + license — see
`docs/STEP_LIBRARY.md`. No license on the source repo = do not import it.
