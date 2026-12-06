# CodeCity on real code bases

CodeCity was run on 11 public repositories:
- 8 well-known projects in 6 languages, from 130 to 7,100 files;
- 3 applications that are vulnerable on purpose, whose documented bugs act as an answer key.

Each result was read by hand and labelled as a real problem, a false alarm or noise. Every false alarm and noise source found was fixed, and each one is now a regression test in [`test/realworld.test.mjs`](../test/realworld.test.mjs) and the other suites.

All numbers below are measured, including the misses.

## How it was run

- **Command line:** `node cli/codecity.mjs <checkout>`, with git history, on a 4-core Linux machine.
- **Web app:** the real app in Chromium, on the same repositories. Every tab was opened: action plan, issues with fixes, risk model, Proof, bug origins, pull-request review, team and export. Each repository was checked at desktop (1440 px) and phone (430 px) width for unreadable or overflowing layouts and console errors.
  - The test machine could not reach the GitHub API, so a test-only stand-in served the app's GitHub requests from the same git clones: real files, real commits, real blame and real merged pull requests. The app code was not changed for this.
- **Dependency checks:** `--deps` calls OSV.dev, which the test machine could not reach. They are not part of these results.

## Results (command line, after the fixes)

| Repository | Main language | Files | Time | High / medium before → after | Traced input flows | First item in the action plan |
|---|---|---:|---:|---|---:|---|
| expressjs/express | JS | 216 | 1.7 s | 0 / 0 → 0 / 0 | 0 | Share knowledge of `lib/view.js` (one person wrote it) |
| pallets/flask | Python | 236 | 3.5 s | 3 / 12 → 3 / 2 | 0 | Import cycle between 20 files |
| gin-gonic/gin | Go | 130 | 1.3 s | 7 / 115 → 1 / 2 | 0 | Very complex function in `tree.go` |
| laravel/framework | PHP | 3,535 | 18.2 s | 160 / 30 → 12 / 5 | 0 | Import cycle between 20 files (Eloquent) |
| google/gson | Java | 320 | 2.5 s | 0 / 4 → 0 / 3 | 0 | Import cycle between 17 files |
| axios/axios | JS | 535 | 5.6 s | 29 / 7 → 1 / 5 | 1 | Very complex function in `lib/adapters/http.js` |
| mrdoob/three.js | JS | 6,113 | 25.7 s | 5 / 178 → 5 / 176 | 2 | User input chooses a file path in `utils/server.js` |
| django/django | Python | 7,105 | 17.0 s | 115 / 265 → 21 / 49 | 0 | Unsafe deserialisation in the file-based cache |
| OWASP/NodeGoat | JS | 111 | 0.9 s | 5 / 11 → 5 / 9 | 5 | User input executed as code (`eval(req.body.preTax)`) |
| juice-shop/juice-shop | TS | 1,500 | 5.7 s | 24 / 28 → 22 / 24 | 17 | Private key committed (`lib/insecurity.ts`) |
| digininja/DVWA | PHP | 252 | 1.3 s | 27 / 18 → 27 / 17 | 36 | User input reaches a SQL query |

How to read the table:
- **The normal projects** lost almost all their high and medium findings, because those were false alarms or test code.
- **The vulnerable apps** kept theirs, because those findings are real.
- **three.js** keeps 176 medium findings. 158 of them are functions with complexity of 30 or more, which is true of that code base.

## The answer key: deliberately vulnerable apps

### DVWA

Each DVWA page comes in four levels. Low, medium and high are vulnerable; *impossible* is the secure reference version.

| Page | Low | Medium | High | Impossible (secure) |
|---|---|---|---|---|
| SQL injection | ✅ traced | ❌ (escaped, but a numeric context) | ❌ (input arrives via the session) | ✅ silent |
| Blind SQL injection | ✅ traced | ❌ (escaped, numeric context) | ✅ traced (cookie) | ✅ silent |
| Command injection | ✅ traced | ✅ traced | ✅ traced | ⚠️ false alarm (an `is_numeric` check per octet is not modelled) |
| Open redirect | ✅ traced | ✅ traced | ✅ traced | ✅ silent |
| File inclusion | ❌ (the include is in another file) | ❌ | ❌ | ✅ silent |
| Reflected / stored XSS | ❌ (HTML is echoed from another file) | ❌ | ❌ | ✅ silent |
| Broken access control | ✅ traced (SQL) | ✅ traced (SQL) | ❌ | ✅ silent |

Tally: SQL injection 1, blind SQL injection 2, command injection 3, open redirect 3, broken access control 2; file inclusion and both XSS pages 0.

Score:
- **Caught:** 11 of the 24 vulnerable levels across these 8 injection-type pages (reflected and stored XSS count as two pages).
- **False alarms:** 1 of the 8 secure versions was flagged.
- **Out of reach:** the logic bugs (CSRF, weak session IDs, CAPTCHA bypass, crypto, CSP, upload type checks) can't be found by a static, single-file scan.
- **Open redirect:** these pages were missed before this round. PHP's `header("Location: " . $x)` is now a modelled redirect.

### OWASP NodeGoat

| Documented vulnerability | Found? |
|---|---|
| Server-side JS injection: `eval(req.body.preTax)` | ✅ traced, with a fix (`JSON.parse`) |
| Open redirect: `res.redirect(req.query.url)` | ✅ traced |
| Server-side request forgery: `needle.get(url + req.query.symbol)` | ✅ traced |
| Stored XSS: `swig` with `autoescape: false` | ✅ new rule from this round |
| ReDoS: `/([0-9]+)+\#/` | ✅ new rule from this round |
| Private key committed (`artifacts/cert/server.key`) | ✅ |
| NoSQL injection through `$where` | ❌ (the input comes from another file) |
| Insecure direct object reference, missing access control, CSRF, plaintext passwords, security headers | ❌ (logic and configuration, not data flow) |
| Vulnerable dependencies | not tested here (needs `--deps` and network access) |

### OWASP Juice Shop

Found:
- the login SQL injection (`routes/login.ts`);
- the search SQL injection (`routes/search.ts`);
- the code injection in `routes/userProfile.ts`;
- the SSRF in `routes/profileImageUrlUpload.ts`;
- the hard-coded RSA private key in `lib/insecurity.ts`;
- the `curl | sh` step in its CI workflow.

Most Juice Shop challenges are logic or browser-side bugs, so no full score is given.

## What this round fixed

**False alarms**

| Problem found | Where | Fix |
|---|---|---|
| `eval(` inside a string literal was reported as a call | express (`test/res.redirect.js`) | The parser's string ranges are checked first. |
| `$db->exec(…)`, Redis `->eval(…)` and `def eval(self)` were reported as eval | laravel, django | The rule ignores method calls and definitions. |
| `res.download(path, { root })` was reported as path traversal | express examples | The `root` option is treated as a safeguard. |
| `password = '$pass_new'` and `"@inquirer/password": "^5.0.2"` were reported as passwords | DVWA, juice-shop | Variables and lockfiles are ignored. |
| `except KeyError: pass` and `pickle.loads(pickle.dumps(x))` | django (208 and 83 hits) | Only catch-all `except` is reported, and round trips are ignored. |
| `cert.pem` was reported as a committed key | gin | A `.pem` file counts only when its name says key or private. |
| Safe nested repeats like `(\.\d+)+` were reported as ReDoS | axios, three.js, CodeCity itself | A group that starts with a fixed character and has no alternatives is exempt; `(\s*a\|\s*)+` is still reported. |
| `mysql://foo:bar@localhost` in a comment was a committed password | CodeCity itself | `foo`, `bar` and similar names count as placeholders. |
| "Add tests for JsonReader.java" and "Add tests for Builder.php" when tests exist | gson, laravel | CamelCase test names (`JsonReaderTest`) count, and Java/PHP imports resolve. |

**Noise**

| Problem found | Where | Fix |
|---|---|---|
| Hundreds of findings in test code (TLS off, `eval`, fake DB URLs) | axios, laravel, django, gin | Test-code findings are informational, except real-format API tokens. |
| `v, _ := m.Get(k)` was a medium "ignored error" | gin (113 hits) | It is now low severity and the wording says "possibly". |
| SQL text inside query builders topped the plan | laravel, django | Untraced patterns are labelled *needs review* and weigh less. |
| A 134-file import cycle outranked security | django | Cycles are medium severity, at most 3 in the plan, and lighter for JVM/PHP. |
| A changelog ranked as the "most bug-prone file" | express (`History.md`) | Only source code is ranked. |
| Proof's top 10 started with `CHANGES.rst` | flask | Proof judges source code only. |
| PR review said tests "always change with History.md" | express | Docs and changelogs are left out of co-change suggestions. |
| "No lockfile" was reported for libraries | express | It is informational, and the wording explains the case for libraries. |

**Missed bugs**

| Problem found | Where | Fix |
|---|---|---|
| Open redirects missed | DVWA | `header("Location: …")` is now a redirect sink. |
| XSS and ReDoS missed | NodeGoat | Two new rules. |

**Interface and speed**

| Problem found | Where | Fix |
|---|---|---|
| The bug-origins list was squeezed into a 22 px column | every repo | It has its own card layout. |
| Long Java paths widened the panel; the import list ran off-screen | gson, flask | Paths and import lists wrap. |
| A browser scan of 2,500 files took 176 s | laravel | The 3D city redraws only when something changes, which brought it to 33 s. It also uses no CPU when idle. |

## Known limits seen in this round

- **Cross-file flows are not followed.** DVWA file inclusion and XSS, and NodeGoat's NoSQL injection, were missed for this reason. A clean result is not proof of safety.
- **Validation in an `if` is not modelled** (for example `is_numeric` on each part), so a correctly validated value can still be flagged.
- **Logic flaws are out of scope:** access control, CSRF and business rules.
