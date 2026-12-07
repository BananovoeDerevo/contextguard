# Changelog

All notable changes to ContextGuard are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/spec/v2.0.0.html).

## [0.1.1] — 2026-12-07

### Added

- Published on crates.io: `cargo install contextguard`.
- Animated demo GIF in the README.
- Launch drafts under `docs/launch/`.

## [0.1.0] — 2026-12-07

First public release.

### Added

- `contextguard scan [PATH]` — audit a repo before feeding it to an AI agent:
  - Hardcoded-secret detection: AWS keys, GitHub tokens, OpenAI-style keys,
    Stripe live keys, Google API keys, Slack tokens, JWTs, bearer tokens,
    private-key headers, and generic `password = "…"` assignments
    (placeholder- and env-lookup-aware to keep false positives down).
  - Prompt-injection phrase detection in context/instruction files.
  - Hidden / bidirectional unicode detection (zero-width and bidi controls).
  - Token-bloat analysis: lockfiles, generated code, duplicated lines,
    minified lines, oversized files and oversized AI instruction files,
    with an estimated dollar waste per run.
  - A–F score, JSON output for CI, `--strict` mode, exit codes for gating.
  - Respects `.gitignore` and `.contextguardignore`, plus per-line
    `contextguard:ignore` suppressions for detector rules and test fixtures.
- `contextguard prune <FILE>` — shrink bloated `CLAUDE.md` / `AGENTS.md` /
  `.cursorrules` style files (duplicate lines, blank-line runs, trailing
  whitespace) with `--write` and CI `--check` modes.
- `contextguard init` — starter `.contextguardignore`.
- `contextguard bench` — scan throughput report.
- Zero runtime dependencies; single static binary; fully offline.
