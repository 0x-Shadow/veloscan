---
name: veloscan-step-author
description: Add or review a planned step in the Veloscan catalogue. Use when implementing a new check, importing an external tool/code from GitHub, or reviewing a proposed step for licence, safety, timeout, and evidence quality.
---

# Veloscan step author

A step is a pre-planned, human-reviewed job. The picker chooses it; the
runner executes fixed templates. Nobody improvises during a scan.

## Workflow

1. Read `docs/STEP_LIBRARY.md` and `docs/SECURITY-SCOPE.md` first.
2. Draft the catalogue row in `steps/catalog.toml`:
   unique snake_case `id`, `needs` finding kinds, `time_s`, honest `risk`,
   `kind`, `source`, `license`, one-sentence `description`.
3. Licence gate: MIT/Apache/BSD only for imported code; record source +
   version + notice in `THIRD_PARTY.md`. No licence = stop.
4. Implement as one fixed Rust function (builtin) or a pinned external
   CLI with fixed argv template. Validate every interpolated value
   (host/port/path) before use; enforce scope allow-list.
5. Enforce a timeout and overall deadline; failures return cleanly.
6. Output must fit the `Finding` contract (kind, asset, severity,
   evidence, confidence). No evidence ⇒ no finding.
7. Add one unit test for pure logic, run it on a local lab target
   (`examples/lab-target.md`), and update `docs/STATUS.md`.

## Red lines

- Never accept picker/AI-supplied commands, code, or free-form strings.
- Never raise `risk` silently; non-`safe` steps need the R2 approval gate.
- Never enable `implemented = true` before steps 3–7 are done.
