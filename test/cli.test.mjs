// Run: node test/cli.test.mjs
// Smoke test of the command line: a temp folder with planted issues, every output format and the CI exit codes.
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from '../cli/codecity.mjs';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'codecity.mjs');
let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? String(info).slice(0, 1500) : ''); } };
const run = (...args) => { const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } }); return { code: r.status, out: r.stdout, err: r.stderr }; };

const dir = mkdtempSync(join(tmpdir(), 'codecity-cli-'));
const put = (p, text) => { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), text); };
try {
  put('src/server.js', `const express = require('express');
const db = require('./db');
const app = express();
app.get('/user', (req, res) => {
  const sql = "SELECT * FROM users WHERE name = '" + req.query.name + "'";
  db.query(sql, (e, rows) => res.json(rows));
});
module.exports = app;
`);
  put('src/db.js', `const mysql = require('mysql');\nmodule.exports = mysql.createConnection(process.env.DATABASE_URL);\n`);
  put('src/legacy.js', `// codecity-ignore\nif (a == b) run();\n`);
  put('fixtures/bad.js', `eval(userCode);\n`);
  put('.codecityignore', `fixtures/\n`);
  put('node_modules/x/index.js', `eval(x)\n`);   // never read (no git: the walker skips node_modules)

  // ---- text
  const t = run(dir, '--no-history');
  ok(t.code === 0, 'exit 0 without --fail-on', t.err);
  ok(/What to fix first/.test(t.out) && /SQL/.test(t.out) && /src\/server\.js:6/.test(t.out), 'text report names the traced SQL flow', t.out);
  ok(/\+ db\.query\(sql, \[req\.query\.name\], \(e, rows\) => res\.json\(rows\)\);/.test(t.out), 'text report shows the fix', t.out);
  ok(/1 finding hidden by codecity-ignore/.test(t.out) && /1 file skipped by \.codecityignore/.test(t.out), 'inline and file ignores applied', t.out);
  ok(!/node_modules/.test(t.out) && !/fixtures\/bad/.test(t.out), 'ignored folders not reported');

  // ---- JSON
  const j = JSON.parse(run(dir, '--json', '--no-history', '-q').out);
  const sql = j.findings.find((x) => x.rule === 'taint-sql');
  ok(sql && sql.line === 6 && sql.flow.length >= 2 && sql.fix?.after.length === 2, 'JSON has the flow and the fix', JSON.stringify(sql));
  ok(j.plan[0].file === 'src/server.js' && j.summary.high >= 1, 'JSON plan + summary', JSON.stringify(j.plan[0]));
  ok(j.riskReason && j.risk === null, 'no history -> no risk, with a reason');

  // ---- SARIF to a file
  const out = join(dir, 'out.sarif');
  ok(run(dir, '--sarif', '--out', out, '--no-history', '-q').code === 0, 'sarif run');
  const s = JSON.parse(readFileSync(out, 'utf8'));
  ok(s.version === '2.1.0' && s.runs[0].results.some((r) => r.ruleId === 'taint-sql' && r.codeFlows), 'SARIF file with the code flow');

  // ---- Markdown
  const md = run(dir, '--md', '--no-history', '-q').out;
  ok(/^# CodeCity report/.test(md) && /- \[ \] \*\*/.test(md), 'markdown checklist', md);

  // ---- CI exit codes
  const f = run(dir, '--fail-on', 'high', '--no-history', '-q');
  ok(f.code === 1 && /at high or above/.test(f.err), '--fail-on high fails on the SQL flow', f.err);
  put('src/server.js', `app.get('/user', (req, res) => { db.query("SELECT * FROM users WHERE name = ?", [req.query.name]); });\n`);
  ok(run(dir, '--fail-on', 'high', '--no-history', '-q').code === 0, 'passes once fixed');
  ok(run(dir, '--fail-on', 'nope').code === 2 && run(join(dir, 'missing')).code === 2 && run('--bogus').code === 2, 'usage errors exit 2');
  ok(/Usage: npm run scan/.test(run('--help').out), '--help');

  // ---- git history (when git is installed)
  const g = (...a) => spawnSync('git', ['-C', dir, ...a], { encoding: 'utf8' });
  if (g('--version').status === 0) {
    g('init', '-q'); g('-c', 'user.name=Ana', '-c', 'user.email=a@example.com', 'add', '-A');
    g('-c', 'user.name=Ana', '-c', 'user.email=a@example.com', 'commit', '-qm', 'first');
    const h = run(dir, '--json', '-q'), jh = JSON.parse(h.out);
    ok(jh.commits === 1 && /too little/.test(jh.riskReason), 'reads git history; too short to predict', jh.riskReason);
  } else pass++;

  ok(parseArgs(['x', '--json', '--top', '3']).dir === 'x' && parseArgs(['--sarif']).format === 'sarif', 'argument parsing');
} finally { rmSync(dir, { recursive: true, force: true }); }

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
