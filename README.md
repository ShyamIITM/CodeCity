# CodeCity

**See any codebase as a city. Find out what to fix first, and how.**

CodeCity reads a repository's code and its git history and turns them into a 3D city: folders are districts, files are buildings, and colour shows what needs attention. Behind the picture it does real analysis:
- it traces user input to dangerous calls;
- it predicts which files will need bug fixes next, with a model tested on projects it never saw;
- it maps how the code is really wired;
- it turns all of it into one ranked to-do list, with the fixed code ready to copy.

It runs entirely in your browser (no server, no install) or on your machine from the command line, so private code never has to leave it.

![CodeCity on OWASP NodeGoat: the action plan beside the 3D city](docs/overview.jpg)

## What it does for you

| | What you get | Who it helps |
|---|---|---|
| **What to fix first** | One ranked list from everything CodeCity checked: security flows, risky files without tests, import cycles, code only one person knows, very complex functions. Each item has the reason, the action, an effort estimate and a link to the evidence. Copy it as a GitHub checklist. | leads, maintainers |
| **Proven issues with fixes** | 58 rules (secrets, injection, unsafe settings, swallowed errors, broken config…), each tied to an exact line and a public weakness (CWE). Where a safe mechanical fix exists, CodeCity writes it: placeholders for SQL, argument lists for shell commands, `textContent` for HTML, environment variables for secrets, the exact version bump for a vulnerable dependency. | every developer |
| **Traced data flows** | For JS/TS, Python, PHP, Java and Go, CodeCity follows untrusted input (a request, the URL) step by step to the call that misuses it, and shows every line of the path. This cuts most false alarms of plain pattern matching. | security reviewers |
| **Bug-risk prediction** | Which files are most likely to need a bug fix soon, from a model trained on 81 public projects. Each score is explained (“changed 34 times by one person, 17 past fixes”) with links to the commits. | reviewers, leads |
| **Proof** | Rewind to any past date: the model sees only the history before it, then you check its top 10 against what really broke afterwards. | anyone who doubts the model |
| **Bug origins** | For each bug fix, which earlier change most likely introduced the bug (the SZZ method), and how long bugs live in this project. | maintainers |
| **Architecture** | Real modules found from the imports, import cycles with the exact loop, files that sit in the wrong folder, and a “module clarity” score for the code compared with its folders. | architects, newcomers |
| **Review a change** | Paste a pull request: a risk level built from measured facts, the PR's new code scanned line by line, files that usually change with these but are missing, suggested reviewers. | reviewers |
| **Team** | Who knows what, what would be left without an expert if someone left, and good first files for newcomers. | leads, newcomers |
| **Export** | Markdown report, action-plan checklist, **SARIF** (for GitHub code scanning and IDEs) and JSON. | everyone |

![NodeGoat's eval injection, traced from the request to the call, with its suggested fix](docs/traced-flow-fix.jpg)

## Quick start

**In the browser:** open the app (GitHub Pages) or `index.html`, paste a GitHub link and press *Build city*.
The start screen offers real projects to try (Express, Flask, Gin, OWASP NodeGoat). For private repositories or deeper history, add a read-only GitHub token
(*Add token*, top right); it goes only to api.github.com, straight from your browser.

**Locally:** no dependencies to install; you need Node 18+ and Python 3 (for the static server).

```bash
npm run serve        # then open http://localhost:8080
```

**On your own code, offline, from the command line:**

```bash
npm run scan -- path/to/your/repo
```

```bash
npm run scan -- . --sarif --out codecity.sarif     # for GitHub code scanning
```

```bash
npm run scan -- . --fail-on high                   # exit code 1 if a high-severity issue is found (for CI)
```

Other options: `--json`, `--md`, `--deps` (check dependency versions on OSV.dev; the only network call), `--no-history`, `--top N`.
The command line runs the exact same analysis as the web app, and reads `git log` for the risk model and ownership.

![The command line on OWASP NodeGoat](docs/cli.png)

**In CI:** copy [`examples/codecity-ci.yml`](examples/codecity-ci.yml) to `.github/workflows/`. Findings appear as code-scanning alerts on your pull requests, with the traced path and the suggested fix.

**Silencing a finding you have checked:** add `// codecity-ignore` (or `# codecity-ignore`) on the line or the line above, optionally followed by rule ids. To skip whole paths, add a `.codecityignore` file: one path per line, with optional rule ids; see [this repository's own](.codecityignore). Both the app and the command line honour them.

## Does the risk model work?

Every number below is measured on projects the model never saw during training (10-fold cross-validation grouped by repository), and `model.json` holds the current values.

| | CodeCity | “Most-edited files” baseline |
|---|---|---|
| Ranking accuracy (ROC AUC), 79 projects | **0.86** | 0.79 |
| Projects where it beats the baseline | **75 of 79** | |
| Hits in its top 10 | **45%** | 36% |
| Against confirmed bugs only (GitHub “bug” labels), 24 projects | **0.89** | 0.83 |
| With only 100 commits of history (no token) | **0.85** | 0.74 |

The model is a logistic regression over signals from history (changes, authors, past fixes, co-changes, recency) and from the code (size, decisions, imports in and out, tests, proven issues). It is retrained by a GitHub Action ([`train/`](train/)). A high score means “likely to need a fix”, never “has a bug”: the Issues tab is for proven problems. Bug fixes are recognised from commit messages, so projects that don't write “fix” are under-counted.

![Proof on Flask: rewinding to a past date and checking the prediction](docs/proof.jpg)

![Bug origins on Flask: each fix and the earlier change that introduced the bug](docs/origins.jpg)

## Tested on real code bases

CodeCity was run on 11 real repositories: Express, Flask, Gin, Laravel, gson, axios, three.js and Django, plus the deliberately vulnerable OWASP NodeGoat, OWASP Juice Shop and DVWA. Every finding was read by hand and every false alarm was fixed and turned into a regression test. For example, Laravel went from 160 high-severity findings to 12, and Django from 265 medium to 49. The vulnerable apps kept their real ones: NodeGoat's `eval` injection, open redirect, SSRF, XSS and ReDoS; DVWA's SQL, command and redirect injections.
[docs/real-world-results.md](docs/real-world-results.md) has the full tables, including what is still missed.

## How it works

[how.html](how.html) explains the architecture, the full rule catalogue, the model card and the known limits. In short:

- **Parsing:** [Tree-sitter](https://tree-sitter.github.io/) (WebAssembly) parses 13 languages in a Web Worker. That gives exact functions, complexity and comments, and makes taint tracking possible.
- **Taint tracking:** this follows sources (request data, URL, cookies) through assignments, string building, destructuring and one level of local calls, to sinks (SQL, shell, eval, file paths, HTML, redirects, server-side fetch). Sanitisers stop the trace.
- **Architecture:** imports and co-changes form a graph. Tarjan's algorithm finds the cycles; Louvain community detection finds the modules. Newman modularity is shown as “module clarity”.
- **Bug origins:** refined SZZ. The lines a fix removed are blamed on the commit before the fix, ignoring blank lines, comments, tests and docs.
- **Action plan:** score = severity × confidence × blast radius, where blast radius grows with the number of files that import the file and with its predicted risk.

## Project structure

```
index.html, style.css      the web app (static, served as-is)
how.html                   how it works, rule catalogue, model card
src/core/                  analysis: pure JavaScript, runs in the browser and in Node
  scan.js                    58 rules, dependency check (OSV.dev)
  ast.js, taint.js           Tree-sitter structure and taint tracking
  arch.js, szz.js            architecture map, bug origins
  risk.js, codestats.js      bug-risk model and code signals
  fixes.js, plan.js          suggested fixes, action plan
  sarif.js, pipeline.js      SARIF export, merging and ignore rules shared by app and CLI
src/data/                  GitHub API access
src/ui/                    views (overview, issues, risk, review, team), 3D city, code viewer
src/workers/               scan and parser Web Workers
cli/codecity.mjs           the command line
train/                     model training (GitHub Action)
test/                      432 checks: node test/run.mjs
vendor/                    three.js, Tree-sitter runtime and grammars (MIT)
examples/codecity-ci.yml   GitHub workflow for your repository
```

## Testing

```bash
npm test
```

432 checks across 11 suites:
- the rules: every rule on vulnerable and safe code;
- taint tracking on real parses, including false alarms found on real projects;
- suggested fixes: the exact fixed code;
- the action plan;
- SARIF;
- the command line: every output format and exit code;
- architecture, bug origins, the risk model and PR risk;
- false alarms found on real projects (Express, Django, Laravel, DVWA, NodeGoat…) that must stay silent, next to the dangerous version that must still be reported.

The GitHub Action runs them before every retraining.

CodeCity also checks itself. `npm run scan -- .` finds no import cycles in its own code, and its own `.codecityignore` explains why the test fixtures are skipped.

## Limits

- Taint tracking follows one level of calls inside a file. Flows that cross files or go through frameworks it doesn't model can be missed; a missing finding is not proof of safety.
- The browser version reads at most 300 commits (40 without a token) and 2,500 files; the command line has no such limit.
- Suggested fixes are offered only where the change is mechanical and safe. Always read them before applying.
- Bug-origin tracing in the browser needs a token, because GitHub only offers line blame through its GraphQL API.

## License

MIT, see [LICENSE](LICENSE). Bundled: three.js (MIT), Tree-sitter and its grammars (MIT).
