// Run: node test/sarif.test.mjs
import { toSarif, hash } from '../src/core/sarif.js';
import { suggestFix } from '../src/core/fixes.js';

let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? JSON.stringify(info, null, 1) : ''); } };

const findings = [
  { rule: 'taint-sql', sev: 'high', conf: 'likely', file: 'src/api/orders.ts', line: 14, snippet: '  db.query(sql);', detail: 'Traced: HTTP request: req.query.id → line 14 (3 steps)',
    flow: [{ line: 12, code: 'const id = req.query.id;', note: 'HTTP request: req.query.id', src: 'web' }, { line: 13, code: 'const sql = "SELECT * FROM o WHERE id = " + id;', note: 'joined into a string' }, { line: 14, code: 'db.query(sql);', note: 'used in SQL: query()' }] },
  { rule: 'js-loose-equality', sev: 'low', conf: 'certain', file: 'src/ui/My Cart.tsx', line: 3, snippet: 'if (a == b) {}' },
  { rule: 'vulnerable-dependency', sev: 'high', conf: 'certain', file: 'package-lock.json', line: 7, snippet: 'lodash@4.17.15', advisory: 'GHSA-p6mc-m468-83gw', pkg: 'lodash', version: '4.17.15', fixed: '4.17.21', ecosystem: 'npm', detail: 'CVE-2020-8203' },
  { rule: 'js-loose-equality', sev: 'low', conf: 'certain', file: 'src/a.js', line: 9, snippet: 'x == 1' },
];
const s = toSarif(findings, { version: '2.0.0', fixFor: suggestFix });
const run = s.runs[0];
ok(s.version === '2.1.0' && s.$schema.includes('sarif-2.1.0'), 'SARIF 2.1.0 header');
ok(run.tool.driver.name === 'CodeCity' && run.tool.driver.version === '2.0.0', 'driver');
ok(run.tool.driver.rules.length === 3, 'one rule per distinct id', run.tool.driver.rules.map((r) => r.id));
ok(run.results.length === 4, 'one result per finding');
ok(run.results.every((r) => run.tool.driver.rules[r.ruleIndex].id === r.ruleId), 'ruleIndex points at its rule');
const sql = run.results.find((r) => r.ruleId === 'taint-sql');
ok(sql.level === 'error' && sql.locations[0].physicalLocation.region.startLine === 14, 'level + line');
ok(sql.codeFlows[0].threadFlows[0].locations.length === 3 && sql.codeFlows[0].threadFlows[0].locations[0].location.message.text.startsWith('HTTP request'), 'taint path as codeFlow');
ok(sql.fixes?.[0].description.text === 'Pass the values as query parameters', 'suggested fix attached');
const rule = run.tool.driver.rules.find((r) => r.id === 'taint-sql');
ok(rule.properties['security-severity'] === '8.0' && rule.properties.tags.includes('external/cwe/cwe-89'), 'security severity + CWE tag', rule.properties);
ok(run.tool.driver.rules.find((r) => r.id === 'js-loose-equality').properties['security-severity'] === undefined, 'no security severity for style rules');
ok(run.results.find((r) => r.ruleId === 'js-loose-equality').locations[0].physicalLocation.artifactLocation.uri === 'src/ui/My%20Cart.tsx', 'paths are URI-encoded');
ok(run.results.find((r) => r.ruleId === 'js-loose-equality').level === 'note', 'low -> note');
ok(new Set(run.results.map((r) => r.partialFingerprints['codecity/v1'])).size === 4, 'fingerprints unique');
const moved = toSarif([{ ...findings[1], line: 30 }]).runs[0].results[0];
ok(moved.partialFingerprints['codecity/v1'] === run.results[1].partialFingerprints['codecity/v1'], 'fingerprint survives a line shift');
ok(hash('abc') === hash('abc') && hash('abc') !== hash('abd') && /^[0-9a-f]{8}$/.test(hash('x')), 'hash');
ok(toSarif([]).runs[0].results.length === 0, 'empty run is valid');
ok(JSON.parse(JSON.stringify(s)).runs[0].results.length === 4, 'serialisable');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
