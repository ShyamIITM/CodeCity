// Tests for bug-fix detection, issue references, code signals and risk prediction.  node test/model.test.mjs
import { isFix, isKeywordFix, predictRisk, zscore, FEATURE_DEFS, describe } from '../src/core/risk.js';
import { refs, isConfirmedFix } from '../train/issues.mjs';
import { fileMetrics, linkMetrics } from '../src/core/codestats.js';
import { analyseSource } from '../src/core/insights.js';
let pass = 0, fail = 0;
const ok = (c, name) => { if (c) pass++; else { fail++; console.log('FAIL', name); } };
const C = (msg, files = ['src/a.js']) => ({ msg, files: files.map((path) => ({ path })) });

// bug-fix detection
ok(isFix(C('fix crash in parser')), 'crash fix counts');
ok(isFix(C('fix: handle empty cart')), 'conventional fix counts');
ok(isFix(C('Fix race condition on KeyboardInterrupt')), 'race fix counts');
ok(isFix(C('Validate style() color arguments, fix explicit black color argument')), '"style" word alone is not cosmetic');
ok(isFix(C('fix(debug): version mismatch')), '"version" is not cosmetic');
ok(!isFix(C('fix typo in readme')), 'typo is not a bug');
ok(!isFix(C('Fix lint error')), 'lint is not a bug, even with "error"');
ok(!isFix(C('docs: fix broken link')), 'docs: prefix is not a bug');
ok(!isFix(C('chore: fix line break')), 'chore: is not a bug');
ok(isFix(C('docs: fix example that crashes')), 'docs commit naming a crash still counts');
ok(!isFix(C('fix bug', ['docs/guide.md'])), 'docs-only commit is not a bug');
ok(!isFix(C('fix flaky test', ['test/a.test.js'])), 'test-only commit is not a bug');
ok(!isFix(C('Merge branch fix-thing')), 'merge is not a bug');
ok(isKeywordFix(C('fix typo')), 'v1 keyword detector unchanged');

// issue references
ok(refs('fix parser (#12), closes #345').join() === '12,345', 'refs parsed');
ok(isConfirmedFix(C('Handle empty cart (#12)'), new Set([12])), 'commit referencing a bug issue is confirmed');
ok(!isConfirmedFix(C('Add feature (#13)'), new Set([12])), 'non-bug reference is not confirmed');
ok(!isConfirmedFix(C('Add feature (#13)'), null), 'no labels -> not confirmed');

// code metrics + linking
const m = new Map([
  ['src/a.js', fileMetrics('src/a.js', "import b from './b';\nimport c from './c.js';\nif (x) { y(); }\n", [])],
  ['src/b.js', fileMetrics('src/b.js', "import c from './c';\nexport default 1;\n", [{ sev: 'high' }, { sev: 'info' }])],
  ['src/c.js', fileMetrics('src/c.js', 'export const c = 1;\n', [])],
]);
ok(fileMetrics('README.md', '# hi') === null, 'non-code files have no code metrics');
ok(m.get('src/b.js').issues === 1, 'only high/medium findings counted');
const L = linkMetrics(m, ['src/a.js', 'src/b.js', 'src/c.js', 'src/d.py', 'test/c.test.js', 'README.md']);
ok(L.get('src/c.js').fanIn === 2, 'fan-in counts importers');
ok(L.get('src/a.js').fanOut === 2, 'fan-out counts resolved imports');
ok(L.get('src/c.js').hasTest === 1 && L.get('src/b.js').hasTest === 0, 'matching test file detected');
ok(L.get('src/d.py').known === false && L.get('src/d.py').code === true, 'unread code file marked unknown');
// found on google/gson: JsonReaderTest.java (CamelCase) tests JsonReader.java; Java imports resolve to files
{
  const J = 'gson/src/main/java/com/google/gson/', T = 'gson/src/test/java/com/google/gson/';
  const src = { [J + 'stream/JsonReader.java']: 'package com.google.gson.stream;\nimport com.google.gson.Strictness;\nclass JsonReader {}', [J + 'Strictness.java']: 'package com.google.gson;\nenum Strictness {}',
    [T + 'stream/JsonReaderTest.java']: 'import static com.google.gson.stream.JsonToken.NAME;\nclass JsonReaderTest {}', [J + 'stream/JsonToken.java']: 'enum JsonToken {}', [T + 'TestGson.java']: 'class TestGson {}', [J + 'Gson.java']: 'class Gson {}' };
  const jm = linkMetrics(new Map(Object.entries(src).map(([p, t]) => [p, fileMetrics(p, t)])), Object.keys(src));
  ok(jm.get(J + 'stream/JsonReader.java').hasTest === 1, 'CamelCase FooTest.java counts as a test of Foo.java');
  ok(jm.get(J + 'Gson.java').hasTest === 1, 'TestFoo.java counts as a test of Foo.java');
  ok(jm.get(J + 'Strictness.java').fanIn === 1 && jm.get(J + 'stream/JsonToken.java').fanIn === 1, 'Java imports (and import static Type.member) resolve to files', [...jm].map(([p, v]) => [p, v.fanIn]));
}
// found on laravel/framework: tests import classes with `use Illuminate\\Database\\Query\\Builder;`
{
  const php = { 'src/Illuminate/Database/Query/Builder.php': '<?php\nnamespace Illuminate\\Database\\Query;\nclass Builder {}',
    'tests/Database/DatabaseQueryBuilderTest.php': '<?php\nuse Illuminate\\Database\\Query\\Builder;\nuse Mockery as m;\nclass DatabaseQueryBuilderTest {}' };
  const pm = linkMetrics(new Map(Object.entries(php).map(([p, t]) => [p, fileMetrics(p, t)])), Object.keys(php));
  ok(pm.get('src/Illuminate/Database/Query/Builder.php').fanIn === 1, 'PHP use statements resolve to files (PSR-4)');
}
const py = linkMetrics(new Map([['pkg/core.py', fileMetrics('pkg/core.py', 'from ._compat import x\nfrom pkg.util import y\n')]]), ['pkg/core.py', 'pkg/_compat.py', 'pkg/util.py']);
ok(py.get('pkg/core.py').fanOut === 2 && py.get('pkg/_compat.py').fanIn === 1 && py.get('pkg/util.py').fanIn === 1, 'python relative + absolute imports resolve');

// no catastrophic regex
const t0 = Date.now(); analyseSource('a.java', (' '.repeat(5000) + 'x\n').repeat(3)); ok(Date.now() - t0 < 200, 'function regex is linear');

// zscore imputes unknown values as the mean
const z = zscore([[1, NaN], [3, 2], [5, 4]]);
ok(z[0][1] === 0 && Math.abs(z[1][1] + 1) < 1e-9, 'NaN -> 0 (repo mean)');

// predictRisk with code signals on part of the files
const commits = []; for (let i = 0; i < 40; i++) commits.push({ sha: 's' + i, date: 1e12 + i * 1e8, author: 'a' + (i % 3), msg: i % 4 ? 'feat: x' : 'fix: crash', files: [{ path: 'src/a.js', ch: 5 }, { path: i % 2 ? 'src/b.js' : 'src/c.js', ch: 2 }] });
const files = ['src/a.js', 'src/b.js', 'src/c.js', 'src/d.py', 'test/c.test.js', 'README.md'].map((path) => ({ path, size: 500 }));
const model = { features: ['churn', 'size', 'fixes', 'loc', 'fanIn', 'hasTest'], w: [0.5, 0.3, 0.4, 0.2, 0.2, -0.1], b: -1 };
const r = predictRisk(files, commits, model, L);
ok(r.ok && r.source === 'pretrained', 'pretrained model with code features applies');
ok([...r.risk.values()].every((v) => v > 0 && v < 1), 'all files scored, including unread ones');
ok(r.risk.get('src/a.js') > r.risk.get('README.md'), 'busy, fixed, imported file ranks above README');
ok(r.contrib.get('src/c.js').some((c) => c.key === 'fanIn'), 'contributions include code signals');
ok(describe('fanIn', r.stats.get('src/c.js')) === 'imported by 2 files', 'plain-English code signal');
ok(describe('loc', r.stats.get('src/d.py')) === 'code not read', 'unread file explained honestly');
ok(predictRisk(files, commits.slice(0, 5), model, L).ok === false, 'confidence gate still applies');
ok(Object.values(FEATURE_DEFS).every(([label, fn]) => typeof label === 'string' && typeof fn === 'function'), 'feature registry well-formed');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
