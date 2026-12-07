# Contributing to ContextGuard

Thanks for helping make AI agents safer to point at real codebases.

## Ground rules

- **Zero runtime dependencies.** ContextGuard is std-only on purpose: the whole
  supply-chain pitch is "one static binary, nothing to audit but us".
  If you think a crate is worth it, open an issue first and make the case.
- Fully offline, always. No telemetry, no network calls, ever.
- Never commit a real credential — not even a revoked one. Tests build fake
  token shapes at runtime (see `tests/cli.rs`) so scanners don't trip on the
  test suite itself. Example keys from vendor documentation are OK.
- Keep false positives boring: every new rule needs a positive *and* a
  negative test.

## Dev loop

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- scan examples/dangerous
```

## Adding a detection rule

1. Add the pattern in `src/main.rs` (`classify_candidate`,
   `generic_assignment`, or `INJECTION_PHRASES`).
2. Add a positive test and a "should ignore this" test.
3. Update the README feature list if it's user-facing.

## Pull requests

Small, focused PRs with a test that fails before / passes after.
Run `cargo fmt` — CI enforces it.
