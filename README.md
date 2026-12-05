# CodeCity — Git Forensics

Zero-install web app: paste any GitHub repo URL (public, or private with a read-only token) and explore it as a 3D city.

- **Districts** = folders, **buildings** = files (treemap layout)
- **Height** = estimated LOC or churn; **color** = hotspot (churn × size), churn, age, or bus factor
- **Arcs** = temporal coupling (files that change together)
- Click a building for authors, bus factor, recent commits, co-changed files; 2D top-down mode
- Runs fully in the browser via the GitHub REST API — no backend, no build step

Without a token the anonymous API limit (60 req/h) allows ~40 commits per analysis; add a
GitHub token (no scopes needed) to analyse up to 300. Results are cached in localStorage for 24h.
Deep-link: `index.html#owner/repo:subfolder`.

## Deploy (free)
Settings → Pages → Deploy from branch → `main` / root.

## Proven issues (Issues tab) — evidence, not guesses
`scan.js` reads the actual file contents (all text file types) in a Web Worker and reports only
problems it can point at: **file + line + the code**, why it matters, how to fix it, and the CWE it maps to.
48 rules cover committed secrets (masked), `.env`/key files, merge-conflict markers, SQL/command injection,
`eval`, disabled TLS, weak randomness/hashes, empty catch blocks, broken JSON/YAML, risky Dockerfiles and
GitHub Actions, deep nesting/long functions, plus language packs for JS/TS, Python, Java/Kotlin, Go, C/C++,
PHP, Ruby, Rust and shell. Each finding has a confidence label (**certain / likely / check**). Dependencies from
lock files are checked against the public **OSV.dev** vulnerability database. Rules are unit-tested:
`node test/rules.test.mjs`. False positives can be dismissed ("Not a problem") and the list exported as a
GitHub checklist.

## Bug-risk prediction (trained, validated, explainable)
The score is a logistic regression on 8 git-history signals (churn, size, lines changed, authors,
minor-author share, co-change partners, past fixes, recency), z-scored within each repo.
- **Trained offline** on 30 public repos in 8 languages (`train/train.mjs`, list in `train/repos.txt`):
  features from the older 75% of history → label "got a bug-fix commit in the newest 25%".
- **Validated leave-one-repo-out**: every repo is scored by a model that never saw it.
  Current `model.json`: **AUC 0.80** vs 0.70 for a commit-count-only baseline; beats the baseline on 29/30 repos.
- **Retrain**: Actions → *Train risk model* → Run workflow (also runs monthly, commits `model.json`).
  Locally: `node train/train.mjs`.
- **Receipts**: clicking a building shows each signal's contribution and links to the actual bug-fix commits.
- **Confidence gate**: repos with < 10 commits get no score at all; if a repo has ≥ 30 commits and ≥ 6 fixes,
  the model is also forward-tested on that repo and the result shown (marked *weak* below AUC 0.6).

## History replay
The timeline slider / ▶ button replays the sampled commits: files appear when they are added,
and glow by how recently they changed ("heat trail").

## Features for real work
| Tab | Who it helps | What it does |
|---|---|---|
| **City** | everyone | Search, fly-to, inspector with plain-English advice ("split this", "no tests found", "only X knows this"), code viewer with complexity, TODOs and import graph |
| **Start here** | beginners | Auto-generated onboarding: files to read first, what each folder is for, good first files, risky areas, glossary, guided camera tour |
| **Review PR** | reviewers | Paste a PR number or file list → risk level, forgotten co-change partners (blast radius), stale tests, suggested reviewers, copy-as-PR-comment checklist |
| **People** | leads | Who owns what; "if X left" knowledge-loss simulation; single points of failure |
| **Report** | teams | Downloadable Markdown health report (hotspots, risk, ownership, hidden dependencies, onboarding) |
