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

## What's new (v5 · deep analysis)
The **Deep analysis** card at the top of the Explore tab shows three things:
- traced data flows (user input reaching SQL, a shell, eval and so on);
- the architecture map (import cycles and real modules);
- bug origins (which commit introduced each fix's bug).

The header shows the build version. If you don't see **v5**, press Ctrl+Shift+R.

## Deploy (free)
Settings → Pages → Deploy from branch → `main` / root.

## How it works
See **[how.html](how.html)** (linked as *How it works* in the app): architecture diagram, the live model card,
held-out scores per repo, the full rule catalogue and the known limits.

## Proven issues (Issues tab): evidence, not guesses
`scan.js` reads the actual contents of every text file in a Web Worker and reports only problems it can point at:
**file + line + the code**, why it matters, how to fix it, and the CWE it maps to. 56 rules cover:
- committed secrets (shown masked) and `.env`/key files;
- merge-conflict markers;
- SQL and command injection, `eval`, disabled TLS, weak randomness and hashes;
- empty catch blocks;
- broken JSON/YAML, risky Dockerfiles and GitHub Actions;
- language packs for JS/TS, Python, Java/Kotlin, Go, C/C++, PHP, Ruby, Rust and shell.

Each finding is labelled **certain / likely / check**. Dependencies from 9 lock-file formats are checked against
**OSV.dev**. False alarms can be dismissed, and the list exported as a GitHub checklist.

### Real parsing (Tree-sitter, 13 languages)
Code in JS, TS, TSX, Python, Java, Go, Rust, C, C++, C#, PHP, Kotlin and shell is parsed in the browser with
**Tree-sitter** (WebAssembly, `vendor/tree-sitter/`, MIT/Unlicense). This gives:
- exact functions with line ranges, cyclomatic complexity, nesting depth and parameter count;
- a name-based call graph ("called 14× in 6 files");
- fewer false alarms: pattern matches the parser shows to be inside comments are dropped;
- exact *complex / deeply nested / long function* findings.

### Taint tracking (does user input really reach it?)
`taint.js` runs on the Tree-sitter tree for JS/TS, Python, PHP, Java and Go. It follows untrusted input (request
parameters, form fields, the URL) through assignments, destructuring, string building and one level of calls into
local functions. It reports a finding only when that input reaches a dangerous call: SQL, shell, `eval`, file
paths, HTML, server-side fetch or redirects. Sanitizers (`parseInt`, `shlex.quote`, `htmlspecialchars`, …) clear
the taint. Each finding shows the full path, line by line, and replaces the plain pattern match on that path.
Sources are classed as web, browser or local, so CLI scripts and browser `fetch` don't raise false alarms. It was
checked against 19,000 files from the 94 training repositories, and the false alarms found there are now tests.

## Architecture map (Explore tab)
`arch.js` builds a graph from the imports read out of the code plus files that change together in git:
- **import cycles**: Tarjan's strongly connected components, each with its shortest loop as evidence;
- **real modules**: Louvain community detection, colour mode *Modules (architecture)*;
- **modularity**: Newman's Q for the detected modules vs the folder layout ("folders don't match the wiring");
- **possibly misplaced files**: files that live in one folder but are wired mostly to another.

## Bug origin finder (SZZ)
`szz.js` implements the refined SZZ algorithm. For a bug-fix commit, it takes the lines the fix changed or deleted
(ignoring blank lines, comments, braces, tests and docs) and blames them on the commit before the fix, using
GitHub's GraphQL blame (needs a token). The commits that wrote those lines are the likely origin.
- **Inspector:** a *Where did this bug come from?* button on every bug-fix commit.
- **Proof tab:** traces the last 12 fixes and reports:
  - how long bugs lived;
  - how large the commits that introduced them were, compared with typical commits;
  - how many came from an earlier fix.

  It never names people. Fixes that only add code can't be traced by SZZ and are listed as untraced.

## Proof tab: would it have predicted it?
Pick a past date. CodeCity predicts with **only the history before it**, then shows which of its top-10 files
really needed bug fixes afterwards, with commit links. It compares against random picks and against "most-edited
files", lists the files it missed, and can colour the city green, grey or amber.

## Review tab: PR risk check
Paste a PR number. The risk level is built from measured factors, each with evidence:
- size and spread across the codebase;
- edits to the repo's most bug-prone files;
- recent bug fixes on the same files;
- forgotten co-change partners;
- the author's experience with these files;
- missing tests;
- **proven issues on the exact lines the PR adds** (the PR's head code is scanned and matched to the diff),
  including traced input-to-sink flows where the PR adds any line on the path.

## Bug-risk prediction (trained, validated, explainable)
A logistic regression on signals from git history (churn, size, authors, co-change partners, past fixes,
recency, …) and from the code itself (lines of code, decision points, fan-in/fan-out, matching test file,
proven issues), z-scored within each repo.
- **What counts as a bug:** a fix commit that is not cosmetic (typo, lint, format, docs:/chore:/ci:) and doesn't
  touch only docs, tests or config. In the GitHub Action, commits that reference issues labelled `bug` also count
  as confirmed bugs.
- **Training mirrors real use:** snapshots of 94 public repos, each being the last 300 (or 100) commits → which
  files got a bug fix in the *next* 100 commits.
- **Validated with grouped 10-fold CV by repository:** every repo is scored by a model that never saw it.
  History + code signals reach AUC ≈0.86, against ≈0.79 for "most-edited files". `model.json` holds the exact
  current numbers.
- **Retrain:** Actions → *Train risk model* (also runs monthly, and on changes to `train/`, `risk.js` or
  `codestats.js`). Locally: `node train/train.mjs`.
- **Receipts:** clicking a building shows each signal's contribution and links to the bug-fix commits.

## Tests
302 checks, all run by the GitHub Action before training:
`node test/rules.test.mjs` (166), `node test/taint.test.mjs` (47), `node test/arch.test.mjs` (18),
`node test/szz.test.mjs` (21), `node test/model.test.mjs` (35), `node test/pr.test.mjs` (15).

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
