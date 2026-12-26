---
name: veloscan-chain-designer
description: Design or review a Veloscan chain rule that connects findings into a risk path. Use when adding a rule in src/chain/, scoring chain severity, or writing the plain-English conclusion for a chain.
---

# Veloscan chain designer

Single findings are noise; connected paths are the product. Chains are
built by deterministic rules in `src/chain/rules.rs` — never invented by
the AI picker (it may only explain a finished chain later, roadmap A2).

## Workflow

1. Start from a real lab observation: finding A + finding B together were
   worse than either alone. Write that sentence down first.
2. Express it as a rule: required finding kinds (`needs-all` or counts),
   ordered `steps`, severity, one-sentence `conclusion` a non-expert can
   repeat back.
3. Calibrate severity conservatively (v0.1 ceiling is `low` for header/
   cookie class chains). A chain needs evidence from every step it cites.
4. Add a unit test: triggering combination ⇒ exactly one expected chain;
   missing one ingredient ⇒ no chain.
5. Update `docs/STATUS.md` and the Greek note `notes/02-How-it-works.md`
   if the user-facing story changed.

## Red lines

- No chain without evidence for every link.
- No severity inflation to sound scary; chains must survive a human re-read.
- No probabilistic "the AI felt these connect" links — rules only.
