// Run: node test/plan.test.mjs
import { actionPlan, planChecklist, blast, testReach } from '../src/core/plan.js';

let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? JSON.stringify(info, null, 1) : ''); } };

const files = [
  { path: 'src/db/client.ts', risk: 0.8, fanIn: 12, hasTest: 0, bus: 1, churn: 20, top: [['Ana', 18]], loc: 300 },
  { path: 'src/api/orders.ts', risk: 0.6, fanIn: 2, hasTest: 1, bus: 2, churn: 9 },
  { path: 'src/util/fmt.ts', risk: 0.2, fanIn: 0, hasTest: 0 },
  { path: 'scripts/dev.ts', risk: 0.1, fanIn: 0 },
];
const sql = (file, conf = 'likely') => ({ rule: 'taint-sql', sev: 'high', conf, file, line: 10, title: 'SQL injection', detail: 'req.query.id → query()' });
const plan = actionPlan({
  files,
  findings: [
    sql('src/util/fmt.ts'), sql('src/db/client.ts'),
    { rule: 'js-loose-equality', sev: 'low', conf: 'certain', file: 'src/util/fmt.ts', line: 3, title: 'Loose equality' },
    { rule: 'js-loose-equality', sev: 'low', conf: 'certain', file: 'src/util/fmt.ts', line: 9, title: 'Loose equality' },
    { rule: 'todo-marker', sev: 'info', conf: 'certain', file: 'src/util/fmt.ts', line: 1 },
  ],
  arch: { cycles: [{ files: ['src/api/orders.ts', 'src/db/client.ts'], loop: ['src/db/client.ts', 'src/api/orders.ts', 'src/db/client.ts'] }] },
  functions: [{ file: 'src/api/orders.ts', name: 'checkout', line: 40, complexity: 31 }, { file: 'src/util/fmt.ts', name: 'small', line: 1, complexity: 4 }],
  fixFor: (x) => (x.rule === 'taint-sql' ? { title: 'Pass the values as query parameters' } : null),
});
ok(plan[0].kind === 'security' && plan[0].file === 'src/db/client.ts', 'SQL in a widely used file comes first', plan.map((p) => p.id));
const i1 = plan.findIndex((p) => p.id === 'f:taint-sql|src/db/client.ts'), i2 = plan.findIndex((p) => p.id === 'f:taint-sql|src/util/fmt.ts');
ok(i1 >= 0 && i2 > i1, 'same finding ranks higher where more files depend on it');
ok(plan[0].action === 'Pass the values as query parameters' && plan[0].effort === 'S', 'suggested fix becomes the action, effort S');
const eq = plan.filter((p) => p.id.startsWith('f:js-loose-equality'));
ok(eq.length === 1 && /2×/.test(eq[0].title), 'repeated rule in one file grouped', eq);
ok(!plan.some((p) => p.id.includes('todo-marker')), 'info / TODO items left out');
ok(plan.some((p) => p.id === 't:src/db/client.ts') && !plan.some((p) => p.id === 't:src/api/orders.ts') && !plan.some((p) => p.id === 't:src/util/fmt.ts'), 'tests item only for risky untested files');
ok(plan.some((p) => p.kind === 'design' && /client\.ts → orders\.ts/.test(p.why)), 'cycle item shows the loop');
ok(plan.some((p) => p.id === 'o:src/db/client.ts' && /Ana made 90%/.test(p.why)), 'single-owner critical file');
ok(plan.some((p) => p.id === 'x:src/api/orders.ts:40') && !plan.some((p) => p.id.startsWith('x:src/util')), 'only very complex functions');
ok(plan.every((p, i) => i === 0 || plan[i - 1].score >= p.score), 'sorted by score');
ok(actionPlan({}).length === 0, 'empty input -> empty plan');
ok(actionPlan({ findings: Array.from({ length: 40 }, (_, i) => sql(`f${i}.js`)), limit: 10 }).length === 10, 'limit respected');
ok(blast(0, null) === 1 && blast(100, 0.9) > blast(2, 0.9), 'blast radius grows with fan-in');
// ties: same score -> deterministic order by file then line
const t = actionPlan({ findings: [sql('b.js'), sql('a.js')] });
ok(t[0].file === 'a.js' && t[1].file === 'b.js', 'ties broken by path');
{
  const r = testReach(new Map([['test/app.test.js', ['index.js']], ['index.js', ['lib/a.js']], ['lib/a.js', ['lib/b.js']], ['lib/c.js', ['lib/b.js']]]));
  ok(r.has('index.js') && r.has('lib/b.js') && !r.has('lib/c.js'), 'tests reach files through imports', [...r]);
  const p = actionPlan({ files: [{ path: 'lib/x.js', risk: 0.9, tested: true }, { path: 'test/x.test.js', risk: 0.9 }, { path: 'lib/y.js', risk: 0.9 }] });
  ok(p.length === 1 && p[0].file === 'lib/y.js', 'no "add tests" for reached files or for tests themselves', p.map((x) => x.id));
}
// found on real projects: a traced injection outranks a huge import cycle (django) and untraced SQL text in a
// query builder (laravel); throwaway test keys rank below real code findings (gin)
{
  const big = Array.from({ length: 134 }, (_, i) => `django/db/m${i}.py`);
  const p = actionPlan({
    findings: [
      { rule: 'taint-sql', sev: 'high', conf: 'likely', file: 'app/routes/login.js', line: 3, flow: [{ line: 1 }, { line: 3 }] },
      { rule: 'sql-injection', sev: 'high', conf: 'check', file: 'src/Grammar.php', line: 9 },
      { rule: 'empty-catch', sev: 'medium', conf: 'certain', file: 'lib/http.js', line: 5 },
      { rule: 'secret-private-key', sev: 'high', conf: 'certain', file: 'testdata/certificate/key.pem', line: 1 },
    ],
    arch: { cycles: [{ files: big, loop: big.slice(0, 3) }] },
  });
  const at = (id) => p.findIndex((x) => x.id.includes(id));
  ok(at('taint-sql') === 0, 'traced injection first', p.map((x) => x.id));
  ok(at('taint-sql') < at('c:'), 'traced injection above a 134-file cycle', p.map((x) => x.id));
  ok(p.find((x) => x.id.startsWith('c:'))?.sev === 'medium', 'import cycles are medium severity');
  ok(at('empty-catch') < at('sql-injection'), 'certain medium finding above an untraced SQL pattern', p.map((x) => x.id));
  ok(at('empty-catch') < at('secret-private-key'), 'test key below a real code finding', p.map((x) => x.id));
}
{
  const p = actionPlan({ findings: [{ rule: 'key-file-committed', sev: 'high', conf: 'certain', file: 'certs/server.key', line: 0 }, { rule: 'secret-private-key', sev: 'high', conf: 'certain', file: 'certs/server.key', line: 1 }] });
  ok(p.length === 1 && p[0].id.includes('secret-private-key'), 'a committed key file is one plan item, not two (NodeGoat)', p.map((x) => x.id));
}
const md = planChecklist(plan.slice(0, 2), 'acme/shop');
ok(md.startsWith('## CodeCity action plan for acme/shop') && (md.match(/- \[ \]/g) || []).length === 2 && md.includes('`src/db/client.ts:10`'), 'checklist markdown', md);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
