# Launch posts — ContextGuard

Ready-to-paste drafts. Stagger them: Hacker News first, Reddit 24h later,
social posts after that. Reply to every comment in the first hours — early
engagement matters more than the initial blast. Never reuse the exact same
text across platforms.

Install line everywhere: `cargo install contextguard`

---

## 1. Hacker News (Show HN)

**Title:**
Show HN: ContextGuard – stop your AI agent from reading your secrets

**Body:**

> I built ContextGuard, a small Rust CLI that audits a repo before you point a
> coding agent (Claude Code, Cursor, Copilot…) at it.
>
> The idea: everything in the repo root is now *context* — and context is both
> an attack surface and a billing surface. An agent will happily read your
> `.env`, ingest a 50k-token `package-lock.json`, and follow an "ignore
> previous instructions" line planted in a third-party README. Nobody checks
> that layer.
>
> ```bash
> cargo install contextguard
> contextguard scan .
> ```
>
> It reports leaked secrets (masked), prompt-injection phrases, invisible
> unicode smuggling, and token bloat with an estimated dollar cost — graded
> A–F, with a JSON mode and `--strict` exit codes for CI. There's also
> `contextguard prune CLAUDE.md`, which shrinks duplicated/blank-line-bloated
> instruction files that get resent to the model on every run.
>
> Demo fixture in the repo scores 43 (F): an AWS example key, a hardcoded
> password, an injection line, and a lockfile burning ~53k tokens per run.
> The project's own repo scores 100 (A) — it dogfoods itself in CI, which
> produced my favorite bug so far: the scanner flagged its *own* detection
> rules as prompt injections. That's now handled with a per-line
> `contextguard:ignore` suppression (semgrep-style) and a stricter PEM check.
>
> Constraints I set myself: zero dependencies (std-only, no clap/regex),
> fully offline, single file. It scans its own repo in single-digit
> milliseconds. It's MIT.
>
> Honest limitations: it's heuristic, not a SAST/gitleaks replacement, token
> counts are the ~4 chars/token approximation, and false positives on weird
> codebases are exactly what I need feedback on.
>
> https://github.com/BananovoeDerevo/contextguard

Attach the demo GIF as the first comment/reply if HN asks for a demo, or link
the README (the GIF is embedded there).

---

## 2. Reddit — r/rust

**Title:**
I dogfooded my scanner until it flagged itself: building a std-only Rust CLI to audit what AI agents read

**Body:**

> ContextGuard: a Rust CLI that scans a repo before Claude Code / Cursor reads
> it — for leaked secrets, prompt-injection strings, hidden unicode, and
> token bloat (lockfiles, generated code, duplicated lines) with a $ estimate.
>
> Things I found interesting while building it:
>
> - **Zero deps on purpose.** No clap, no regex, no rayon. Hand-rolled arg
>   parsing, a tiny wildcard matcher for `.gitignore`-style patterns, and
>   token-shape classifiers (AWS/GH/OpenAI/Stripe/JWT…) over extracted
>   candidates. The whole tool is one std-only `main.rs`, and it scans its
>   own repo in ~6ms. The pitch is "audit me easily".
> - **Dogfooding caught real false positives.** First self-scan: score 0 (F).
>   My own injection-phrase table and test fixtures all fired. Fixes that
>   shipped: require a *contiguous* PEM header instead of the words appearing
>   anywhere on a line, and add a `contextguard:ignore` per-line suppression
>   (like `nosemgrep`) for code that legitimately discusses the patterns.
> - **`prune` for instruction files.** `CLAUDE.md`/`AGENTS.md` files accrete
>   duplicated rules and get resent every run. Mechanical dedup + blank-line
>   collapse cut my deliberately-bloated fixture from 487 → 54 tokens.
>
> MIT, offline, `cargo install contextguard`.
> https://github.com/BananovoeDerevo/contextguard
>
> Roast my heuristics — false positives in the wild are the thing I most want
> reports on. What would you add next: exact BPE token counting? A hosted
> demo you can point at any public repo?

---

## 3. Reddit — r/programming / r/ClaudeAI (24h later, different angle)

**Title:**
Your AI coding agent reads your whole repo — including your .env and that 52k-token lockfile

**Body:**

> Quick realization that led to a weekend project: we now paste entire repos
> into models, but nobody audits that layer. Secrets in `.env`, prompt
> injections in third-party files, and useless context (lockfiles, generated
> code, minified bundles) all go straight into the prompt — and straight onto
> your invoice, every single run.
>
> ContextGuard (Rust, zero deps, offline) scans a repo first: secrets,
> injections, hidden unicode, token waste quantified in tokens and dollars,
> A–F grade, CI-friendly JSON + exit codes. Demo fixture scores 43 (F).
>
> https://github.com/BananovoeDerevo/contextguard
> `cargo install contextguard`

---

## 4. X / Twitter thread

**1/**
Your AI coding agent reads your entire repo before writing a single line.

Including your .env. And that 52,575-token package-lock.json. Every run. 🧵
[attach docs/demo.gif]

**2/**
I built ContextGuard — a Rust CLI that audits your repo before the agent does:

🔑 leaked secrets (masked)
💉 prompt injections + hidden unicode
💸 token bloat, priced in $

43 (F) on my deliberately-terrible fixture. 100 (A) on its own repo.

**3/**
It also prunes bloated CLAUDE.md / AGENTS.md files — duplicated rules get
resent to the model on every run.

487 → 54 tokens on the demo fixture.

**4/**
Zero dependencies. Fully offline. One static binary.

`cargo install contextguard`

If it saves your API bill once, a ⭐ helps other devs find it:
https://github.com/BananovoeDerevo/contextguard

---

## 5. LinkedIn / Ukrainian dev communities (UA)

**Title:**
Зробив ContextGuard — сканер того, що читає ваш AI-агент

**Body:**

> Наш coding agent тепер читає весь репозиторій до того, як напише
> хоч рядок коду. Разом із кодом — ваш `.env`, 52-тисячний `package-lock.json`
> і фраза «ignore previous instructions» із чужого README.
>
> Зібрав ContextGuard (Rust, нуль залежностей, офлайн):
>
> - шукає витоки секретів у контексті (AWS/GH/OpenAI ключі тощо, у звіті — маскування)
> - ловить prompt-ін'єкції та невидимі unicode-символи
> - рахує роздутий контекст у токенах і доларах: lockfiles, generated code, дублі
> - `contextguard prune CLAUDE.md` ріже роздуті інструкції: 487 → 54 токени на демо-фікстурі
> - оцінка A–F, JSON для CI, exit codes — ставиться в GitHub Actions однією стрічкою
>
> Демо-фікстура в репозиторії отримує 43 (F), сам проєкт — 100 (A), сканування займає мілісекунди.
>
> `cargo install contextguard`
> https://github.com/BananovoeDerevo/contextguard
>
> Якщо ловили себе на думці, що агент «з'їв» зайвого — буду вдячний за фідбек,
> особливо за приклади false positives на реальних репозиторіях.

---

## 6. Blog post outline (dev.to / Hashnode / Habr)

**Title:** Your repo is now a prompt. Audit it before your agent does.

1. Hook: the agent reads everything — here's what mine found.
2. The three problems: secrets, injections, silent token waste (with $ math).
3. Walkthrough of the demo fixture (43/F) — attach GIF early.
4. `prune`: the 487 → 54 story, and why instruction files bloat.
5. Dogfooding horror story: scanner flags its own rules → contiguous PEM
   check + `contextguard:ignore` suppression design.
6. Design constraints: std-only Rust, offline, one file — trade-offs.
7. Limitations, honestly: heuristics, ~4 chars/token estimates, not SAST.
8. Try it: `cargo install contextguard`, CI snippet, ask for false-positive
   reports and starred repos to test against.

---

## 7. Awesome-lists & directories (one-liners)

For PRs to curated lists (e.g. awesome-rust → Security), keep it one line:

> **contextguard** — audit a repo before an AI agent reads it: finds leaked
> secrets, prompt injections, hidden unicode and token bloat (std-only Rust CLI).

---

## Posting checklist

- [ ] GIF verified in README on desktop + mobile widths
- [ ] `cargo install contextguard` tested from a clean CARGO_HOME
- [ ] CI + release badges green on the repo front page
- [ ] HN: post Tue–Thu, ~8:00–10:00 US Pacific; stay online for comments
- [ ] Reddit: r/rust first, general subs 24h later with the rewritten angle
- [ ] Reply to every comment within the first 2 hours; thank critics, log
      false-positive reports as issues with repro files
- [ ] Do NOT buy stars or use engagement pods — GitHub bans this and it
      poisons the repo's trending history
