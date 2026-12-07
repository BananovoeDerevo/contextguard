# Integrations

ContextGuard is built to slot into the places that already gate a repo:
GitHub Actions, pre-commit, and JSON/SARIF consumers.

All snippets below assume the tool is installed with
`cargo install contextguard` (or come pre-installed by the reusable
workflow / pre-commit definitions).

## GitHub Actions — reusable workflow (recommended)

```yaml
name: ContextGuard

on:
  push:
    branches: [main]
  pull_request:

jobs:
  contextguard:
    permissions:
      contents: read
      security-events: write # only needed for SARIF upload
    uses: BananovoeDerevo/contextguard/.github/workflows/contextguard.yml@v0.4.0
    with:
      strict: true
      format: sarif
      upload_sarif: true
      base: ${{ github.base_ref }}
```

The `base` input switches to diff mode: only files changed against the
merge-base are scanned, and only findings on introduced lines are reported —
the right semantics for a PR gate. It also checks out full history
(`fetch-depth: 0`) automatically.

Inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | What to scan |
| `base` | _(empty)_ | Base ref for diff mode (e.g. `${{ github.base_ref }}`) |
| `strict` | `false` | Fail on HIGH findings too |
| `format` | `text` | `text`, `json`, or `sarif` |
| `baseline` | _(empty)_ | Baseline file suppressing accepted findings |
| `price_per_mtok` | _(empty = $3.00)_ | Your model's USD / 1M input tokens |
| `crate_version` | _(latest)_ | Pin a crates.io version |
| `upload_sarif` | `false` | Upload SARIF to GitHub code scanning |

## GitHub Actions — plain steps

Equivalent without the reusable workflow:

```yaml
- uses: actions/checkout@v4
- uses: dtolnay/rust-toolchain@stable
- run: cargo install contextguard --locked
- run: contextguard scan . --strict --sarif > contextguard.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: contextguard.sarif
    category: contextguard
```

Note the `if: always()` on the upload step: a blocking scan exits `1`, and
you still want the results in the Security tab. The job stays red — that is
the point of `--strict`.

## pre-commit

```yaml
repos:
  - repo: https://github.com/BananovoeDerevo/contextguard
    rev: v0.4.0
    hooks:
      - id: contextguard
```

This runs `contextguard scan . --strict` over the whole tree. To fail only
on critical findings, override the args:

```yaml
    hooks:
      - id: contextguard
        args: [scan, .]
```

## Diff mode (PR gates)

```bash
contextguard diff . --base main   # vs merge-base(main, HEAD), incl. untracked
contextguard diff .               # uncommitted changes vs HEAD
contextguard diff . --staged      # staged (index) changes only — pre-commit style
```

Pure renames and mode changes introduce no lines, so they report no
findings even if the moved file already contained issues.

Only changed files are scanned, and only findings on introduced lines are
reported — a secret that already lives on an untouched line won't block your
PR (that's what baselines are for). JSON output includes `diff_base` and
`changed_files`. Requires `git` on PATH; in the reusable workflow the
`base` input handles history depth for you.

## Baseline (accept known findings once)

```bash
contextguard baseline .                     # writes .contextguard-baseline.json
contextguard scan . --strict --baseline .contextguard-baseline.json
```

Baselined findings are suppressed by a stable fingerprint that ignores line
numbers, so unrelated edits don't resurrect them. Commit the baseline file
like a lockfile; regenerate it when you accept new findings:

```bash
contextguard baseline .   # overwrites with the current finding set
```

## Pricing estimates for your model

Token-waste estimates use $3.00 / 1M input tokens by default. Match your
actual model:

```bash
contextguard scan . --price-per-mtok 15
# or, for every invocation in CI:
export CONTEXTGUARD_PRICE_PER_M_TOKENS=15
```

Calibrate token density the same way (`--chars-per-token 3.5`, or
`CONTEXTGUARD_CHARS_PER_TOKEN=3.5`): measure your real tokenizer's counts
on a sample file, divide characters by tokens, and pin the result.

`prune` accepts both flags.
