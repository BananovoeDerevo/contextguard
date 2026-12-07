# Changelog

All notable changes to ContextGuard are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/spec/v2.0.0.html).

## [0.4.0] — 2026-12-07

### Added

- `diff --staged`: compare the index instead of the working tree (the
  right mode for pre-commit hooks; the shipped hook now uses it).
- `--chars-per-token N` (and `CONTEXTGUARD_CHARS_PER_TOKEN`) to calibrate
  token-density estimates to a provider/language instead of the default
  ~4 chars/token. Exact BPE vocabularies are deliberately out of scope
  for a zero-dependency binary; calibration against real tokenizer
  counts is the supported path.

### Fixed

- Pure renames/mode changes in diff mode no longer surface pre-existing
  findings: tracked files now default to an empty added-line set, and
  only diff hunks populate it (new/untracked files stay "all lines").

## [0.3.0] — 2026-12-07

### Added

- Diff mode: `contextguard diff [PATH] [--base <REF>]` scans only files
  changed against a base ref (merge-base semantics, untracked files
  included) and reports only findings on lines the change introduced.
  Default base is `HEAD` (uncommitted changes). JSON output gains
  `diff_base` and `changed_files`.
- Reusable workflow gains a `base` input (full-history checkout + diff
  mode) for PR gating, and a matching `contextguard-diff` pre-commit hook.

## [0.2.0] — 2026-12-07

### Added

- `--sarif` output (SARIF 2.1.0) for GitHub code scanning, with stable
  partial fingerprints.
- Baseline workflow: `contextguard baseline [PATH] [OUT]` records current
  findings; `contextguard scan --baseline <FILE>` suppresses them.
  Fingerprints ignore line numbers, so unrelated edits keep suppressions.
  Generated `.contextguard-baseline.json` / `contextguard.sarif` artifacts
  are skipped by the walker.
- `--price-per-mtok N` (and `CONTEXTGUARD_PRICE_PER_M_TOKENS` env) to price
  token estimates for your model instead of the $3.00 blended default.
- Parallel scanning across scoped worker threads for trees with 32+ files;
  output stays deterministically sorted.
- `.pre-commit-hooks.yaml` and a reusable GitHub Actions workflow
  (`.github/workflows/contextguard.yml`) with optional SARIF upload.

### Changed

- `files_scanned` now counts only text files actually scanned (binary or
  unreadable files are reported under `files_skipped`).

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
