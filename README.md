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
    --json --out report.json          # Terminal 2
```

Windows: `cargo run -- scan http://127.0.0.1:8000 --i-am-authorised`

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
| `src/scan/` | Fast deterministic checks (TCP, HTTP headers) |
| `src/chain/` | Finding → risk-chain rules |
| `src/steps/` + `steps/` | Planned-step catalogue (code + TOML source) |
| `src/ai/` | Next-step picker (rules now, LLM later, same trait) |
| `src/runner/` | Executes a picked step (guarded, catalogue-only) |
| `src/report/` | Text + JSON output |
| `docs/` | Architecture, status, roadmap, step-library rules |
| `notes/` | Obsidian learning vault (Greek, simple words) |
| `skills/` | Agent-skill playbooks for contributors |

## Status

v0.1.0 skeleton: real TCP port checks + HTTP header checks + chain rules +
rule-based next-step picker, with unit tests. First benchmark (local lab
target): ~2.1s end-to-end. HTTPS checks, TOML catalogue
loading, LLM picker, and the web UI are roadmap items — see `docs/STATUS.md`
for exactly what is done, pending, and deliberately not built yet.

## License

MIT. External steps/tools must record source + license — see
`docs/STEP_LIBRARY.md`. No license on the source repo = do not import it.
