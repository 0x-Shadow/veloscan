# Third-party notices

Veloscan v0.1.0 contains no imported third-party scanner code or step
implementations. Dependencies are ordinary Rust crates (see `Cargo.toml`
and `Cargo.lock` when it is generated): `clap`, `serde`, `serde_json`,
`url` — all under MIT/Apache-2.0 terms.

Rule for future imports (see `docs/STEP_LIBRARY.md`): every external step,
tool, or code snippet must be listed here with:

- name and source URL
- exact version or commit
- license name, with the copyright notice preserved in the repo

No license on the source = it does not go in. When in doubt, write it
yourself or skip it.
