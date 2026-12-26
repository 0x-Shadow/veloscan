# GitHub — publishing & day-to-day

This repo was created and pushed with the GitHub CLI. To keep working on it:

## First push (already done for v0.1.0)

```bash
git init -b main
git add -A
git commit -m "feat: v0.1.0 skeleton - fast scan, chains, step catalogue"
gh repo create veloscan --public --source=. --remote=origin --push \
  --description "Fast, planned, evidence-first web security scanner (Rust)"
```

## Everyday loop

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
git add -A
git commit -m "type(scope): what changed and why"
git push
```

Commit style: `feat(scan):`, `fix(chain):`, `docs(status):`, `chore:` —
and update `docs/STATUS.md` in the same commit whenever behaviour changes.

## Rules that keep the repo clean

- Never commit `target/`, reports with real evidence, `.env`, or keys
  (`.gitignore` already covers the first three — double-check anyway)
- New step imported from GitHub → add source + license to
  `steps/catalog.toml` **and** `THIRD_PARTY.md` in the same commit
- Releases: tag `vX.Y.Z`, write the benchmark numbers (lab seconds,
  findings, false alarms) in the release notes — speed claims need receipts
- Branch + PR for anything bigger than a typo; CI must be green to merge
