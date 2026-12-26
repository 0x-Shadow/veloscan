# Security scope & responsible use

Veloscan is a defensive scanner for systems you own or are authorised in
writing to test. This page is policy, enforced in code where possible.

## The rules

1. **Authorisation gate.** The CLI refuses to scan without
   `--i-am-authorised`. That flag is a promise, not a formality: use it
   only for local labs, CTF targets, your own sites, or contracted scope.
2. **Scope is an allow-list.** Today: the single target URL. Roadmap S4:
   explicit multi-host lists, re-checked before every step. Anything
   outside scope is refused, never “probably fine”.
3. **Passive by default.** v0.1 checks are read-only (connect + GET /).
   Steps above `risk = "safe"` require operator approval (roadmap R2)
   and must never be destructive by default.
4. **Quiet by design.** Short timeouts, small request budgets, honest
   `User-Agent`. “Hide” in Veloscan means *polite + private* (rate
   limits, redaction, executive view) — not evading a defender on a
   target you have no right to test.
5. **Evidence with care.** Reports can contain headers/cookies. Treat
   `report.json` like a secret: redact before sharing, never commit
   real evidence to git (`evidence/` is git-ignored).

## Reporting a problem in Veloscan itself

Open a private security advisory on GitHub, or email the maintainer.
Do not file public issues with exploit details for the tool itself.

## If you find a real vulnerability while lab-testing

Follow the rules of the lab/CTF programme. For real-world sites you own:
fix, retest with `--json`, keep the before/after reports as your proof.
