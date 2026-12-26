# Step library — how planned steps are allowed in

Veloscan’s power comes from its catalogue of pre-planned steps. That power
is also its risk: every imported step is code (or a tool invocation) you
are choosing to trust. These rules are the price of admission.

## What a step is

```toml
[[steps]]
id = "unique_snake_case_id"
needs = ["finding_kind_that_triggers_it"]
time_s = 5
risk = "safe"            # safe = passive/read-only; anything else needs approval
kind = "builtin"         # builtin | external-cli (future: library)
source = "veloscan"      # or the upstream repo URL
license = "MIT"
implemented = true
description = "One sentence a 17-year-old could repeat back."
```

## Where steps may come from

1. **Your own Rust code** — preferred. You learn it, you maintain it.
2. **GitHub projects with a permissive license** (MIT, Apache-2.0, BSD).
   Record source URL + license + version in the catalogue row and in
   `THIRD_PARTY.md` with the copyright notice preserved.
3. **External CLI tools** (nmap, nuclei, …) — invoked as pinned-version
   programs with fixed argument templates. Validate every interpolated
   value (host, port, path) before it reaches argv.

## Never import

- Code with **no license** (no license = no permission, legally)
- GPL/AGPL code into an MIT binary without understanding copyleft impact
- “Download and run this script” installers, curl-pipe-shell, unpinned
  `latest` binaries, or anything you have not read
- Steps that need credentials you do not have, or that attack outside scope

## Before a step earns `implemented = true`

- [ ] License checked and recorded (`source`, `license`, version)
- [ ] Code read end-to-end by a human; no network calls beyond its job
- [ ] Fixed templates: picker supplies validated settings, never raw text
- [ ] Timeout + hard deadline; failure returns cleanly, never hangs the scan
- [ ] `risk` honestly labelled; non-`safe` steps wired to approval (R2)
- [ ] One unit test (pure logic) + one lab-target run noted in STATUS.md
- [ ] Evidence output fits the `Finding` contract (kind/asset/severity/evidence)
- [ ] Manifest fields set: `contract_version`, `step_version`, `timeout_ms`,
      `max_output_bytes`; external binaries pinned by `binary_sha256` when
      distributed (enforced at runtime when present)

## AI’s role with steps

The picker (current rules, future LLM) may **choose** a step and fill
settings from already-discovered assets/endpoints. It may not create
steps, edit step code, or invent commands during a scan. New step ideas
from the AI go into a human-reviewed backlog first — same as any PR.

## Naming

Step IDs are snake_case verbs: `check_tls_config`, `review_open_ports`.
Finding kinds are also snake_case nouns: `missing_security_header`.
If a name needs a paragraph to explain, rename it.
