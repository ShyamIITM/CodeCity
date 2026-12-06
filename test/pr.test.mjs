// PR risk tests.  node test/pr.test.mjs
import { addedLines, prRisk } from '../src/core/prrisk.js';
let pass = 0, fail = 0;
const ok = (c, name) => { if (c) pass++; else { fail++; console.log('FAIL', name); } };

// diff parsing: which new-file lines does the PR add?
const patch = `@@ -1,3 +1,4 @@
 a
-b
+B
+C
 d
@@ -10,2 +11,3 @@ function x() {
 k
+new
 l`;
ok([...addedLines(patch)].join() === '2,3,12', 'added lines parsed across hunks: ' + [...addedLines(patch)].join());
ok(addedLines(undefined).size === 0, 'no patch -> nothing');

// a small analysis
const mk = (path, risk, authors) => ({ path, risk, authors: new Map(authors), churn: 5 });
const files = [mk('src/core/a.js', 0.9, [['alice', 9]]), mk('src/core/b.js', 0.2, [['alice', 3]]), mk('src/ui/c.js', 0.1, [['bob', 2]]), mk('test/a.test.js', 0.1, [['alice', 1]])];
for (let i = 0; i < 16; i++) files.push(mk(`lib/f${i}.js`, 0.05, [['carol', 1]]));
const a = { files, byPath: new Map(files.map((f) => [f.path, f])) };
const commits = [
  { sha: 'aaa1111', date: 3, author: 'alice', msg: 'fix: crash in a', files: [{ path: 'src/core/a.js' }] },
  { sha: 'bbb2222', date: 2, author: 'alice', msg: 'fix: null deref in a', files: [{ path: 'src/core/a.js' }] },
  { sha: 'ccc3333', date: 1, author: 'bob', msg: 'feat: ui', files: [{ path: 'src/ui/c.js' }] },
];
const impact = { impacted: [['src/core/b.js', { n: 4, via: 'src/core/a.js' }]], missingTests: ['src/core/a.js'] };

const big = prRisk({ paths: ['src/core/a.js', 'src/ui/c.js', 'docs/x.md', 'lib/f2.js'], a, commits, impact,
  pr: { additions: 600, deletions: 50, changed_files: 3, user: { login: 'mallory' } },
  introduced: Object.assign([{ rule: 'sql-injection', sev: 'high', file: 'src/core/a.js', line: 12, snippet: 'q = "x" + id', title: 'SQL injection' }], { scanned: 2 }) });
const ids = big.factors.map((f) => f.id);
ok(big.level === 'High', 'big risky PR is High: score ' + big.score);
ok(big.factors[0].sev === 'high', 'most serious factor first');
ok(ids.includes('introduced') && big.factors.find((f) => f.id === 'introduced').evidence[0].line === 12, 'introduced issue cited with line');
ok(ids.includes('risky') && big.factors.find((f) => f.id === 'risky').evidence[0].file === 'src/core/a.js', 'bug-prone file cited');
ok(ids.includes('cochange'), 'forgotten co-change cited');
ok(big.factors.find((f) => f.id === 'author').pts === 0, 'with little history, unknown author is not penalised');
const many = Array.from({ length: 120 }, (_, i) => ({ sha: 'x' + i, date: -i, author: 'alice', msg: 'feat', files: [] }));
ok(prRisk({ paths: ['src/core/a.js'], a, commits: many, impact: { impacted: [], missingTests: [] }, pr: { additions: 5, deletions: 0, changed_files: 1, user: { login: 'mallory' } } }).factors.find((f) => f.id === 'author').pts === 2, 'with 100+ commits, unknown author is flagged');
ok(big.factors.find((f) => f.id === 'fixes').evidence.some((e) => e.sha === 'aaa1111'), 'recent fix commit linked');
ok(big.factors.find((f) => f.id === 'spread').title.includes('3 areas'), 'spread across areas');
ok(ids.includes('tests'), 'no tests flagged');

const small = prRisk({ paths: ['lib/f1.js', 'test/a.test.js'], a, commits: [...commits, { sha: 'ddd', date: 0, author: 'carol', msg: 'feat', files: [] }], impact: { impacted: [], missingTests: [] },
  pr: { additions: 10, deletions: 2, changed_files: 2, user: { login: 'carol' } }, introduced: Object.assign([], { scanned: 1 }) });
ok(small.level === 'Low' && small.score === 0, 'small clean PR by owner is Low: ' + small.score);
ok(small.factors.every((f) => f.sev === 'ok'), 'only reassuring facts');

const planned = prRisk({ paths: ['src/core/a.js'], a, commits, impact: { impacted: [], missingTests: [] }, pr: null });
ok(!planned.factors.some((f) => f.id === 'size' || f.id === 'author'), 'planned change: no size/author factors');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
